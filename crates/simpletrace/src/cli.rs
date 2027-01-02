//! Command line: `simpletrace [OPTIONS] <BINARY> [-- <COMMAND ARGS>...]`

use std::path::PathBuf;

use clap::{Parser, ValueEnum};
use simpletrace_common::anchor::parse_hex;

const SEPARATORS: &[char] = if cfg!(windows) { &['/', '\\'] } else { &['/'] };

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    Text,
    Ndjson,
}

/// Record the call/ret stream of a program: on Linux, of a native ELF binary or a
/// PE32 binary under wine; on Windows, of a 32-bit or 64-bit PE binary.
#[derive(Parser, Debug)]
#[command(name = "simpletrace", version)]
pub struct Args {
    /// Binary under test. It is executed directly, except for PE files on Linux: there,
    /// the basename identifies the target process below the wine command.
    #[arg(value_name = "BINARY")]
    pub binary: PathBuf,

    /// Output format.
    #[arg(long, value_enum, default_value = "text")]
    pub format: Format,

    /// Range to trace; repeatable, processed in argv order. Each half is
    /// `0xADDR`, `module!0xOFFSET` or `module!symbol`. The first START may also
    /// be omitted (`:END`) for the binary's entry point, or be `@first` for the
    /// very first instruction of the process, inside the loader.
    #[arg(long, value_name = "START[:END]", required = true, value_parser = parse_trace_range)]
    pub trace: Vec<TraceRange>,

    /// Abort (and kill the target) after this many seconds. 0 = unbounded.
    #[arg(long, value_name = "SECS", default_value_t = 0)]
    pub duration: u64,

    /// Once the last range is over, stop recording and leave the target running,
    /// untraced, instead of waiting for it to exit. Another debugger can attach
    /// then. If --duration expires before, the target is killed all the same.
    #[arg(long)]
    pub detach: bool,

    /// Record signals (STOPPED) only if they concern the thread that is being recorded,
    /// inside of a range. By default, they are recorded for the whole session, like
    /// new threads and processes (FORK, VFORK, CLONE) and exits (EXIT) always are.
    #[arg(long)]
    pub only_ranges: bool,

    /// Kill the target once it has raised the same fault this many times in a row,
    /// at the same instruction and address: its handler returns without having
    /// fixed anything. 0 = never.
    #[arg(long, value_name = "COUNT", default_value_t = 10_000)]
    pub max_repeated_faults: u64,

    /// Keep a JSON file with the outcome, the state of every range and the fate of
    /// the target. It is replaced atomically with every change, so it can be read
    /// at any time; `outcome` is null while the recording is running.
    #[arg(long, value_name = "FILE")]
    pub status: Option<PathBuf>,

    /// Do not record the 64-bit layer that runs below a 32-bit program (WoW64): it is
    /// run through at full speed, which makes ranges with many system calls several
    /// times faster. START and END must be in 32-bit code then.
    #[cfg(windows)]
    #[arg(long)]
    pub skip_wow64: bool,

    /// Execute BINARY directly (default for ELF files).
    #[cfg(target_os = "linux")]
    #[arg(long, conflicts_with = "wine")]
    pub direct: bool,

    /// Force wine mode (default for PE files).
    #[cfg(target_os = "linux")]
    #[arg(long)]
    pub wine: bool,

    /// Arguments passed to BINARY. In wine mode, which Linux has: the full command to
    /// launch (`wine game.exe /nointro`).
    #[arg(last = true, value_name = "COMMAND ARGS")]
    pub command: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Anchor {
    Abs(u64),
    /// First instruction after execve; only valid as the first START.
    First,
    /// Offset from the load base of the module with this basename.
    Module {
        name: String,
        offset: u64,
    },
    /// Exported or static symbol of the module with this basename.
    Symbol {
        name: String,
        symbol: String,
    },
}

impl std::fmt::Display for Anchor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Anchor::Abs(a) => write!(f, "0x{a:x}"),
            Anchor::First => f.write_str("@first"),
            Anchor::Symbol { name, symbol } => write!(f, "{name}!{symbol}"),
            Anchor::Module { name, offset } => write!(f, "{name}!0x{offset:x}"),
        }
    }
}

/// `start = None`: the binary's entry point. `end = None`: no end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceRange {
    pub start: Option<Anchor>,
    pub end: Option<Anchor>,
}

pub fn parse_trace_range(s: &str) -> Result<TraceRange, String> {
    let (left, right) = s.split_once(':').unwrap_or((s, ""));
    let half = |h: &str| (!h.is_empty()).then(|| parse_anchor(h)).transpose();
    let range = TraceRange { start: half(left)?, end: half(right)? };
    if range.start.is_none() && range.end.is_none() {
        return Err("empty trace range".into());
    }
    Ok(range)
}

fn parse_anchor(s: &str) -> Result<Anchor, String> {
    if s == "@first" {
        return Ok(Anchor::First);
    }
    let Some((module, offset)) = s.rsplit_once('!') else {
        return parse_hex(s).map(Anchor::Abs);
    };
    // `./prog!0x10` is accepted; modules are matched by basename.
    let name = module.rsplit(SEPARATORS).next().unwrap_or_default();
    if name.is_empty() {
        return Err(format!("empty module name in `{s}`"));
    }
    let name = name.to_string();
    if offset.starts_with(|c: char| c.is_ascii_digit()) || offset.is_empty() {
        return Ok(Anchor::Module { name, offset: parse_hex(offset)? });
    }
    Ok(Anchor::Symbol { name, symbol: offset.to_string() })
}

pub fn validate_ranges(ranges: &[TraceRange]) -> Result<(), String> {
    let first = Some(Anchor::First);
    if ranges.iter().any(|r| r.end == first) || ranges.iter().skip(1).any(|r| r.start == first) {
        return Err("@first is only valid as the START of the first range".into());
    }
    if ranges.iter().any(|r| r.end == Some(Anchor::Abs(0))) {
        return Err("END 0x0 can never be reached".into());
    }
    match ranges.iter().skip(1).position(|r| r.start.is_none()) {
        Some(i) => Err(format!("--trace range #{} has no START; it may be omitted only on the first range", i + 1)),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn abs(a: u64) -> Option<Anchor> {
        Some(Anchor::Abs(a))
    }

    #[test]
    fn hex_is_strict() {
        assert_eq!(parse_hex("0X4013f0"), Ok(0x4013f0));
        for bad in ["4013f0", "0x", "0xg", "-1", "0x+5", "0x1ffffffffffffffff"] {
            assert!(parse_hex(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn range_shapes() {
        let p = |s| parse_trace_range(s).unwrap();
        assert_eq!(p("0x10:0x20"), TraceRange { start: abs(0x10), end: abs(0x20) });
        assert_eq!(p(":0x20"), TraceRange { start: None, end: abs(0x20) });
        assert_eq!(p("0x10"), TraceRange { start: abs(0x10), end: None });
        let module = |name: &str, offset| Some(Anchor::Module { name: name.into(), offset });
        assert_eq!(
            p("./prog!0x10:libc.so.6!0x20"),
            TraceRange { start: module("prog", 0x10), end: module("libc.so.6", 0x20) }
        );
        assert_eq!(p("@first:0x20"), TraceRange { start: Some(Anchor::First), end: abs(0x20) });
        let symbol = Some(Anchor::Symbol { name: "ntdll.dll".into(), symbol: "LdrInitializeThunk".into() });
        assert_eq!(p("ntdll.dll!LdrInitializeThunk"), TraceRange { start: symbol, end: None });
        for bad in [":", "", "0x10:0xz", "0xz", "prog!10", "!0x10"] {
            assert!(parse_trace_range(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_first_range_may_omit_start() {
        let open = parse_trace_range(":0x20").unwrap();
        let full = parse_trace_range("0x10:0x20").unwrap();
        assert!(validate_ranges(&[open.clone(), full.clone()]).is_ok());
        assert!(validate_ranges(&[full.clone(), open]).is_err());
        let first = parse_trace_range("@first:0x20").unwrap();
        assert!(validate_ranges(&[first.clone(), full.clone()]).is_ok());
        assert!(validate_ranges(&[full, first]).is_err());
        assert!(validate_ranges(&[parse_trace_range("0x10:@first").unwrap()]).is_err());
    }

    /// The exact argv shape built by p3pyutil's launcher.
    #[test]
    fn consumer_argv() {
        let a = Args::try_parse_from([
            "simpletrace",
            "--format",
            "ndjson",
            "/g/P.exe",
            "--trace",
            "0x1:0x2",
            "--trace",
            "0x3:0x4",
            "--",
            "wine",
            "/g/P.exe",
            "/nointro",
        ])
        .unwrap();
        assert_eq!(a.format, Format::Ndjson);
        assert_eq!(a.trace.len(), 2);
        assert_eq!(a.command, ["wine", "/g/P.exe", "/nointro"]);
        assert!(Args::try_parse_from(["simpletrace", "/g/P.exe"]).is_err());
    }
}
