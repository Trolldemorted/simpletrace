//! `simpletrace`: record the call/ret stream of a PE32 binary under wine or of
//! a native ELF binary. See README.md.

mod binary;
mod cli;
mod decode;
mod detect;
mod modules;
mod output;
mod ptrace;
mod tracer;

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use libc::pid_t;
use simpletrace_common::anchor::symbol_offset;
use simpletrace_common::Completion;

use crate::binary::Kind;
use crate::cli::{Anchor, Args, Format};
use crate::tracer::{Outcome, Tracer};

/// What to execute, and how to recognise the target below it.
struct Launch {
    command: Vec<CString>,
    /// None: the launched process itself is the target.
    probe: Option<String>,
}

fn main() -> ExitCode {
    let mut args = Args::parse();
    init_logging(args.format);
    let launch = match prepare(&mut args) {
        Ok(launch) => launch,
        Err(e) => {
            eprintln!("simpletrace: {e:#}");
            return ExitCode::from(2);
        }
    };
    match run(args, launch) {
        Ok(code) => code,
        Err(e) => {
            log::error!("WINETRACE_OUTCOME=INTERNAL: {e:#}");
            eprintln!("simpletrace: error: {e:#}");
            ExitCode::from(1)
        }
    }
}

fn init_logging(format: Format) {
    let level = ["SIMPLETRACE_LOG", "WINETRACE_LOG"]
        .iter()
        .find_map(|name| std::env::var(name).ok()?.parse().ok())
        .unwrap_or(log::LevelFilter::Info);
    output::init(format == Format::Ndjson, level);
}

/// Validate the arguments and decide between wine and direct mode.
fn prepare(args: &mut Args) -> Result<Launch> {
    cli::validate_ranges(&args.trace).map_err(anyhow::Error::msg)?;
    let path = &args.binary;
    let kind = binary::kind(path).with_context(|| format!("cannot read `{}`", path.display()))?;
    let cstring = |bytes: &[u8]| CString::new(bytes).context("argument contains NUL");
    // A misspelt symbol should not surface only once its range is due.
    for anchor in args.trace.iter().flat_map(|r| [&r.start, &r.end]).flatten() {
        if let Anchor::Symbol { name, symbol } = anchor {
            if path.file_name().is_some_and(|f| f.to_string_lossy() == name.as_str()) {
                symbol_offset(path, symbol)?;
            }
        }
    }
    let arguments = args.command.iter().map(|a| cstring(a.as_bytes())).collect::<Result<Vec<_>>>()?;

    if args.direct || (kind == Kind::Elf && !args.wine) {
        let mut command = vec![cstring(path.as_os_str().as_bytes())?];
        command.extend(arguments);
        return Ok(Launch { command, probe: None });
    }

    anyhow::ensure!(
        kind == Kind::Pe,
        "`{}` is not {}",
        path.display(),
        if args.wine { "a PE file" } else { "an ELF or PE file" }
    );
    let name = path.file_name().context("BINARY has no file name")?.to_string_lossy().into_owned();
    anyhow::ensure!(name.to_ascii_lowercase().ends_with(".exe"), "`{name}` does not end in `.exe`");
    anyhow::ensure!(!arguments.is_empty(), "wine mode needs a command after `--`, e.g. `-- wine {name}`");
    if args.trace[0].start.is_none() {
        // Relative to the module, because wine may relocate the image.
        let offset = binary::pe_entry_rva(path)?;
        args.trace[0].start = Some(Anchor::Module { name: name.clone(), offset });
    }
    if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
        log::warn!("XDG_RUNTIME_DIR is not set; wine may not find its wineserver");
    }
    Ok(Launch { command: arguments, probe: Some(name) })
}

fn run(args: Args, launch: Launch) -> Result<ExitCode> {
    tracer::install_signal_handlers().context("cannot install signal handlers")?;
    let pid = spawn(&launch.command, args.format == Format::Ndjson)?;
    output::set_log_pid(pid);
    log::info!("[{pid}] launched {:?}", launch.command);

    let duration = (args.duration > 0).then(|| Duration::from_secs(args.duration));
    let requested = args.trace.len();
    let mut tracer = Tracer::new(args.trace, launch.probe, pid, args.max_repeated_faults);
    let outcome = tracer.run(duration)?;
    let fired = tracer.fired();
    let target_ended = matches!(outcome, Outcome::Success | Outcome::TargetKilled);
    let completion = Completion { completed: tracer.completed(target_ended), requested };
    if !matches!(outcome, Outcome::ExecFailed | Outcome::PtraceDenied) {
        output::log_completion(completion);
    }
    let message = match outcome {
        Outcome::Success if !completion.is_full() => {
            format!("INCOMPLETE: target exited after completing {} of {requested} ranges", completion.completed)
        }
        Outcome::Success => {
            log::info!("WINETRACE_OUTCOME=SUCCESS");
            return Ok(ExitCode::SUCCESS);
        }
        // The child has already printed the reason.
        Outcome::ExecFailed => return Ok(ExitCode::from(127)),
        Outcome::PtraceDenied => return Ok(ExitCode::from(1)),
        Outcome::BpNeverFired => "BP_NEVER_FIRED: target exited without reaching the anchor".to_string(),
        Outcome::Timeout => format!("TIMEOUT_ABORT: duration expired, trace is cut short (bp_fired={fired})"),
        Outcome::TargetKilled => format!("TARGET_KILLED: target was killed by a signal (bp_fired={fired})"),
        Outcome::SignalLoop { signal, rip } => format!(
            "SIGNAL_LOOP: target killed after raising {} at 0x{rip:x} {} times in a row; \
             see --max-repeated-faults (bp_fired={fired})",
            tracer::signal_name(signal),
            args.max_repeated_faults
        ),
        Outcome::Interrupted => format!("INTERNAL: interrupted by a signal (bp_fired={fired})"),
    };
    log::error!("WINETRACE_OUTCOME={message}");
    if args.format == Format::Ndjson {
        eprintln!("simpletrace: {message}");
    }
    Ok(ExitCode::from(1))
}

/// Fork and exec `command` as a tracee.
fn spawn(command: &[CString], ndjson: bool) -> Result<pid_t> {
    let mut argv: Vec<_> = command.iter().map(|a| a.as_ptr()).collect();
    argv.push(std::ptr::null());
    match unsafe { libc::fork() } {
        -1 => Err(std::io::Error::last_os_error()).context("fork failed"),
        0 => {
            unsafe {
                // Rust ignores SIGPIPE, and ignored signals survive exec.
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                if ndjson {
                    // The target's own output must not corrupt the stream.
                    libc::dup2(2, 1);
                }
            }
            if let Err(e) = ptrace::traceme() {
                eprintln!("simpletrace: ptrace is not permitted here: {e} (check the container's seccomp and AppArmor profiles)");
                unsafe { libc::_exit(126) }
            }
            unsafe { libc::execvp(argv[0], argv.as_ptr()) };
            eprintln!("simpletrace: cannot execute {:?}: {}", command[0], std::io::Error::last_os_error());
            unsafe { libc::_exit(127) }
        }
        pid => Ok(pid),
    }
}
