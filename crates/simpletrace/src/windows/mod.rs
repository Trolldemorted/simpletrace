//! Windows: native 32-bit and 64-bit programs, with the debug API.

#[cfg(not(target_arch = "x86_64"))]
compile_error!("simpletrace must be built for x86_64; it traces 32-bit programs, too");

mod debug;
mod tracer;

use std::io;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result};
use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT};
use windows_sys::Win32::System::Threading::DEBUG_ONLY_THIS_PROCESS;

use crate::binary::{self, Kind};
use crate::cli::{Anchor, Args, Format};
use crate::output;
use crate::status::{Report, Stop};

pub struct Launch {
    command: Command,
}

impl Launch {
    pub fn program(&self) -> String {
        format!("{:?}", self.command.get_program())
    }
}

pub fn prepare(args: &mut Args) -> Result<Launch> {
    let path = &args.binary;
    anyhow::ensure!(binary::kind(path)? == Kind::Pe, "`{}` is not a PE file", path.display());
    let name = path.file_name().context("BINARY has no file name")?.to_string_lossy().into_owned();
    if args.trace[0].start.is_none() {
        args.trace[0].start = Some(Anchor::Module { name, offset: binary::pe_entry_rva(path)? });
    }
    // A bare name would be searched for in PATH.
    let mut command = Command::new(std::path::absolute(path)?);
    command.args(&args.command).creation_flags(DEBUG_ONLY_THIS_PROCESS);
    // Otherwise, the heap of a debugged process checks and fills its blocks, and a
    // program that uses uninitialised memory behaves differently.
    if std::env::var_os("_NO_DEBUG_HEAP").is_none() {
        command.env("_NO_DEBUG_HEAP", "1");
    }
    if args.format == Format::Ndjson {
        // The target's own output must not corrupt the stream.
        command.stdout(Stdio::from(io::stderr()));
    }
    Ok(Launch { command })
}

/// Launch the target and record it.
pub fn run(args: Args, mut launch: Launch, report: &mut Report) -> Result<Stop> {
    tracer::install_ctrl_handler().context("cannot install the Ctrl+C handler")?;
    if args.format == Format::Ndjson {
        // Nor keep the stream open once it is detached.
        unsafe { SetHandleInformation(io::stdout().as_raw_handle(), HANDLE_FLAG_INHERIT, 0) };
    }
    let child = match launch.command.spawn() {
        Ok(child) => child,
        Err(e) => {
            eprintln!("simpletrace: cannot execute {}: {e}", launch.program());
            return Ok(Stop::ExecFailed);
        }
    };
    output::set_log_pid(child.id() as i32);
    log::info!("[{}] launched {:?}", child.id(), launch.command);
    let duration = (args.duration > 0).then(|| Duration::from_secs(args.duration));
    tracer::Tracer::new(args, child.id(), report).run(duration)
}
