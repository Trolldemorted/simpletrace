//! `simpletrace`: record the call/ret stream of a program. See README.md.

mod binary;
mod cli;
mod decode;
#[cfg(target_os = "linux")]
mod linux;
mod modules;
mod output;
mod phases;
mod status;
#[cfg(windows)]
mod windows;

use std::process::ExitCode;

use anyhow::Result;
use clap::Parser;
use simpletrace_common::anchor::symbol_offset;
use simpletrace_common::status::Outcome;

use crate::cli::{Anchor, Args, Format};
#[cfg(target_os = "linux")]
use crate::linux as platform;
use crate::status::{Report, Stop};
#[cfg(windows)]
use crate::windows as platform;

/// What a target dies of.
const FATAL: &str = if cfg!(windows) { "an unhandled exception" } else { "a signal" };

fn main() -> ExitCode {
    let mut args = Args::parse();
    init_logging(args.format);
    let mut report = match Report::new(args.status.take(), &args.trace, args.only_ranges) {
        Ok(report) => report,
        Err(e) => {
            eprintln!("simpletrace: {e:#}");
            return ExitCode::from(2);
        }
    };
    let launch = match prepare(&mut args) {
        Ok(launch) => launch,
        Err(e) => {
            eprintln!("simpletrace: {e:#}");
            report.finish(Outcome::InvalidArguments, Some(format!("{e:#}")));
            return ExitCode::from(2);
        }
    };
    let ndjson = args.format == Format::Ndjson;
    let (outcome, message) = run(args, launch, &mut report).unwrap_or_else(|e| (Outcome::Internal, format!("{e:#}")));
    // In text mode, the log goes to stderr anyway. The child has already printed the last two.
    if ndjson && !matches!(outcome, Outcome::Success | Outcome::ExecFailed | Outcome::PtraceDenied) {
        eprintln!("simpletrace: {message}");
    }
    report.finish(outcome, (outcome != Outcome::Success).then_some(message));
    let emitted = output::emit_outcome(report.status());
    match outcome {
        Outcome::Success if emitted.is_ok() => ExitCode::SUCCESS,
        Outcome::ExecFailed => ExitCode::from(127),
        _ => ExitCode::from(1),
    }
}

fn init_logging(format: Format) {
    let level = ["SIMPLETRACE_LOG", "WINETRACE_LOG"]
        .iter()
        .find_map(|name| std::env::var(name).ok()?.parse().ok())
        .unwrap_or(log::LevelFilter::Info);
    output::init(format == Format::Ndjson, level);
}

/// Validate what does not depend on the platform.
fn prepare(args: &mut Args) -> Result<platform::Launch> {
    cli::validate_ranges(&args.trace).map_err(anyhow::Error::msg)?;
    let path = &args.binary;
    binary::kind(path)?;
    // A misspelt symbol should not surface only once its range is due.
    for anchor in args.trace.iter().flat_map(|r| [&r.start, &r.end]).flatten() {
        if let Anchor::Symbol { name, symbol } = anchor {
            if path.file_name().is_some_and(|f| f.to_string_lossy() == name.as_str()) {
                symbol_offset(path, symbol)?;
            }
        }
    }
    platform::prepare(args)
}

/// Returns the outcome and its description.
fn run(args: Args, launch: platform::Launch, report: &mut Report) -> Result<(Outcome, String)> {
    let (program, limit) = (launch.program(), args.max_repeated_faults);
    let stop = platform::run(args, launch, report)?;
    let status = report.status();
    let counts = format!("{} of {} ranges completed", status.completed, status.requested);
    Ok(match stop {
        Stop::TargetExited | Stop::Detached if status.is_complete() => (Outcome::Success, String::new()),
        Stop::TargetExited => (Outcome::Incomplete, format!("target exited with {counts}")),
        Stop::Detached => (Outcome::Incomplete, format!("target detached with {counts}")),
        Stop::BpNeverFired => (Outcome::BpNeverFired, "target exited without reaching the first START".into()),
        Stop::Timeout => (Outcome::TimeoutAbort, format!("--duration expired with {counts}")),
        Stop::TargetKilled => (Outcome::TargetKilled, format!("target was killed by {FATAL} with {counts}")),
        Stop::SignalLoop { signal, rip } => (
            Outcome::SignalLoop,
            format!(
                "target killed after raising {signal} at 0x{rip:x} {limit} times in a row; see --max-repeated-faults"
            ),
        ),
        Stop::Interrupted => (Outcome::Interrupted, format!("interrupted by a signal with {counts}")),
        Stop::ExecFailed => (Outcome::ExecFailed, format!("cannot execute {program}")),
        #[cfg(target_os = "linux")]
        Stop::PtraceDenied => (Outcome::PtraceDenied, "ptrace is not permitted here".into()),
    })
}
