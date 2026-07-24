//! `winetrace` — ptrace-based call/ret tracer for wine-launched PE binaries.
//!
//! ## Synopsis
//!
//! ```text
//! winetrace [OPTIONS] <BINARY> -- <WINE ARGS>...
//! ```
//!
//! See `cli.rs` for the full CLI surface.
//!
//! ## Flow
//!
//! 1. Parse argv (clap derive).
//! 2. Validate ranges; if the first range has no `start`, derive it
//!    from `pe::entry_va(&binary)`.
//! 3. Initialise `simple_logger`.
//! 4. `fork()`. In the child, `ptrace(PTRACE_TRACEME)` then
//!    `execvp(wine_command[0], wine_command)`. In the parent, run
//!    the tracer.
//! 5. Tracer runs the state machine on the wine process tree.
//! 6. On target exit, parent reaps the child and exits.

mod breakpoint;
mod cli;
mod detect;
mod instruction;
mod pe;
mod tracer;

use std::ffi::CString;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::Parser;
use nix::sys::ptrace;
use nix::sys::wait::waitpid;
use nix::unistd::{execvp, fork, ForkResult};
use simple_logger::SimpleLogger;

use crate::cli::{Args, TraceRange, validate_ranges};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("winetrace: error: {e:?}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<()> {
    let mut args = Args::parse();

    // Resolve the binary basename for detection. The PE basename is
    // a mandatory parameter -- winetrace refuses to operate without
    // it, because detection at first EXEC relies on matching the
    // basename against /proc/<pid>/cmdline. Empty/non-`.exe` names
    // are rejected up front so typos don't quietly pass through.
    // Done before any other validation so a bogus <BINARY>
    // short-circuits with a clear error.
    let basename = args
        .binary
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "BINARY has no filename component; pass the PE path as the positional argument \
                 (e.g. `winetrace /path/to/Patrician3.exe -- wine …`)"
            )
        })?;
    if basename.is_empty() {
        anyhow::bail!("BINARY basename is empty (path ends in `/`?)");
    }
    if !basename.to_ascii_lowercase().ends_with(".exe") {
        anyhow::bail!(
            "BINARY basename `{basename}` does not end in `.exe` -- \
             this tracer is for Windows PE binaries only"
        );
    }

    // Validate ranges.
    validate_ranges(&args.trace).map_err(|e| anyhow::anyhow!(e))?;

    // Set up logging early so startup errors get captured.
    let log_level = match std::env::var("WINETRACE_LOG").as_deref() {
        Ok("trace") => log::LevelFilter::Trace,
        Ok("debug") => log::LevelFilter::Debug,
        Ok("info") => log::LevelFilter::Info,
        Ok("warn") => log::LevelFilter::Warn,
        Ok("error") => log::LevelFilter::Error,
        _ => log::LevelFilter::Info,
    };
    SimpleLogger::new()
        .with_level(log_level)
        .init()
        .context("simple_logger init failed")?;

    // Check wine command is non-empty.
    if args.wine_command.is_empty() {
        anyhow::bail!("no wine command supplied (after `--`)");
    }

    // Derive the first range's start from PE if it was omitted.
    // Done after the basename check so a bogus <BINARY> short-circuits
    // before we try to parse a malformed PE.
    derive_first_range_start(&args.binary, &mut args.trace)
        .context("failed to derive first trace range start from PE")?;

    log::info!("winetrace starting");
    log::info!("binary: {}", args.binary.display());
    log::info!("basename: {basename}");
    log::info!("ranges: {}", format_ranges(&args.trace));
    log::info!("wine command: {:?}", args.wine_command);

    // Fork.
    let pid = match unsafe { fork() } {
        Ok(ForkResult::Parent { child }) => child,
        Ok(ForkResult::Child) => {
            // Child: enable ptrace, then exec wine.
            ptrace::traceme().expect("PTRACE_TRACEME failed in child");
            match exec_wine(&args.wine_command) {
                Ok(_) => unreachable!("execvp returned"),
                Err(e) => {
                    eprintln!("winetrace: child exec failed: {e:?}");
                    std::process::exit(127);
                }
            }
        }
        Err(e) => {
            return Err(anyhow::anyhow!("fork failed: {e}"));
        }
    };

    log::info!("forked wine child pid={pid}");

    // Run the tracer.
    let duration = args.duration.map(std::time::Duration::from_secs);
    let mut tracer = tracer::Tracer::new(&args.trace, &basename, duration);
    tracer.run(pid.as_raw())?;

    // Reap the child if it's still around.
    let _ = waitpid(pid, None);

    Ok(())
}

/// Replace the first range's `None` start with the PE entry VA.
fn derive_first_range_start(binary: &PathBuf, ranges: &mut [TraceRange]) -> Result<()> {
    if ranges.is_empty() {
        return Ok(());
    }
    if ranges[0].start.is_some() {
        return Ok(());
    }
    let entry = pe::entry_va(binary)
        .with_context(|| format!("failed to read PE entry from `{}`", binary.display()))?;
    log::info!("derived first range start from PE entry: 0x{entry:x}");
    ranges[0].start = Some(entry);
    Ok(())
}

fn exec_wine(cmd: &[String]) -> Result<()> {
    let mut cstrs: Vec<CString> = Vec::with_capacity(cmd.len());
    for s in cmd {
        cstrs.push(CString::new(s.as_bytes()).context("wine arg contains NUL")?);
    }
    let program = &cstrs[0];
    let args: Vec<&std::ffi::CStr> = cstrs.iter().map(|c| c.as_c_str()).collect();
    execvp(program, &args).context("execvp wine failed")?;
    // execvp only returns on error.
    std::process::exit(127);
}

fn format_ranges(ranges: &[TraceRange]) -> String {
    ranges
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let start = r
                .start
                .map(|a| format!("0x{a:x}"))
                .unwrap_or_else(|| "PE-entry".to_string());
            let end = r
                .end
                .map(|a| format!("0x{a:x}"))
                .unwrap_or_else(|| "∞".to_string());
            format!("[{i}]: {start} -> {end}")
        })
        .collect::<Vec<_>>()
        .join(", ")
}
