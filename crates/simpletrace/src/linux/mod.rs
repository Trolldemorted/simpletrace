//! Linux: native ELF programs, and PE32 programs under wine, with `ptrace`.

mod detect;
pub mod ptrace;
mod syscalls;
mod tracer;

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::time::Duration;

use anyhow::{Context, Result};
use libc::pid_t;

use crate::binary::{self, Kind};
use crate::cli::{Anchor, Args, Format};
use crate::output;
use crate::status::{Report, Stop};

/// What to execute, and how to recognise the target below it.
pub struct Launch {
    command: Vec<CString>,
    /// None: the launched process itself is the target.
    probe: Option<String>,
}

impl Launch {
    pub fn program(&self) -> String {
        format!("{:?}", self.command[0])
    }
}

/// Decide between wine and direct mode.
pub fn prepare(args: &mut Args) -> Result<Launch> {
    let path = &args.binary;
    let kind = binary::kind(path)?;
    let cstring = |bytes: &[u8]| CString::new(bytes).context("argument contains NUL");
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

/// Launch the target and record it.
pub fn run(args: Args, launch: Launch, report: &mut Report) -> Result<Stop> {
    tracer::install_signal_handlers().context("cannot install signal handlers")?;
    let pid = spawn(&launch.command, args.format == Format::Ndjson)?;
    output::set_log_pid(pid);
    log::info!("[{pid}] launched {:?}", launch.command);

    let duration = (args.duration > 0).then(|| Duration::from_secs(args.duration));
    tracer::Tracer::new(args.trace, launch.probe, pid, args.detach, args.only_ranges, args.max_repeated_faults, report)
        .run(duration)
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
