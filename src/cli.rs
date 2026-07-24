//! Command-line argument parsing for `winetrace`.
//!
//! ## CLI shape
//!
//! ```text
//! winetrace [OPTIONS] <BINARY> -- <WINE ARGS>...
//! ```
//!
//! - `<BINARY>` (positional): path to the Windows PE32 file under test.
//!   Its basename (`Patrician3.exe` / `Patrizia3.exe` / …) is the
//!   detection probe — used to identify the child process at
//!   `PTRACE_EVENT_EXEC` time via `/proc/<pid>/cmdline`.
//! - `--trace START[:END]` (repeatable, in argv order): one
//!   "trace range". Trace ranges are processed **in order**; when
//!   range *N*'s END is reached and range *N+1* exists, the tracer
//!   arms a new BP at *N+1*'s START and resumes single-stepping on
//!   hit. START may be empty (`:END`) **only on the first range** —
//!   it is then derived from the PE's `AddressOfEntryPoint`.
//! - `--duration SEC`: stop after N seconds.
//! - `--`: every remaining argv element (including `--` itself) is
//!   forwarded verbatim to `wine` (via `trailing_var_arg`).

use std::path::PathBuf;
use std::str::FromStr;

use clap::Parser;

/// Top-level argv parsed by `clap`.
#[derive(Parser, Debug)]
#[command(
    name = "winetrace",
    about = "ptrace-based call/ret tracer for wine-launched PE binaries",
    long_about = None,
)]
pub struct Args {
    /// Path to the Windows PE binary. The basename (e.g. `Patrician3.exe`)
    /// is the detection probe used to identify the child process.
    #[arg(value_name = "BINARY")]
    pub binary: PathBuf,

    /// Trace range `START[:END]`. START and END are hex addresses
    /// (mandatory `0x` prefix). START may be empty (`:END`) **only on
    /// the first range** — it is then derived from the PE's
    /// `AddressOfEntryPoint`. Repeatable; ranges run in argv order.
    #[arg(
        long = "trace",
        value_name = "START[:END]",
        value_parser = parse_trace_range,
    )]
    pub trace: Vec<TraceRange>,

    /// Stop tracing after N seconds. 0 = unbounded (still exits on
    /// tracer child exit / SIGINT).
    #[arg(long = "duration", value_name = "SECS")]
    pub duration: Option<u64>,

    /// All args after `--` are passed verbatim to `wine`. Includes
    /// the wine binary path itself.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub wine_command: Vec<String>,
}

/// One trace range. `start = None` means "derive from PE entry point"
/// (only valid on the first range). `end = None` means "single-step
/// forever (until duration)".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceRange {
    pub start: Option<u64>,
    pub end: Option<u64>,
}

/// Parse a `START[:END]` string. Both halves must start with `0x` or
/// `0X` and parse as hex. Empty halves become `None` (only the start
/// half may be empty, and the validator will reject empty-end on
/// the second-or-later range separately).
pub fn parse_trace_range(s: &str) -> Result<TraceRange, String> {
    let (left, right) = match s.split_once(':') {
        Some(parts) => parts,
        None => (s, ""),
    };

    let start = if left.is_empty() {
        None
    } else {
        Some(parse_hex(left).map_err(|e| {
            format!("invalid trace start `{left}`: {e} (hex with 0x prefix required)")
        })?)
    };

    let end = if right.is_empty() {
        None
    } else {
        Some(parse_hex(right).map_err(|e| {
            format!("invalid trace end `{right}`: {e} (hex with 0x prefix required)")
        })?)
    };

    if start.is_none() && end.is_none() {
        return Err("empty trace range `:END` requires END".to_string());
    }

    Ok(TraceRange { start, end })
}

/// Strict hex parser: the `0x`/`0X` prefix is mandatory; no decimal
/// fallback. Used for all address-valued arguments.
pub fn parse_hex(s: &str) -> Result<u64, String> {
    let stripped = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .ok_or_else(|| format!("missing `0x` prefix in `{s}`"))?;
    if stripped.is_empty() {
        return Err(format!("empty hex literal in `{s}`"));
    }
    u64::from_str_radix(stripped, 16).map_err(|e| format!("hex parse failed: {e}"))
}

impl FromStr for TraceRange {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_trace_range(s)
    }
}

/// Validate the parsed `Args`: the first range may omit START; no
/// other range may. Returns Err with a user-facing message if violated.
pub fn validate_ranges(ranges: &[TraceRange]) -> Result<(), String> {
    if ranges.is_empty() {
        return Err(
            "at least one --trace is required (or supply a start address; :END alone is not enough)"
                .to_string(),
        );
    }
    for (i, r) in ranges.iter().enumerate() {
        if r.start.is_none() && i > 0 {
            return Err(format!(
                "--trace range #{i} has empty START; START may be omitted only on the first range"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hex_mandatory_prefix() {
        assert!(parse_hex("0x4013f0").is_ok());
        assert!(parse_hex("0X4013f0").is_ok());
        assert!(parse_hex("4013f0").is_err(), "no implicit hex");
        assert!(parse_hex("0x").is_err(), "no empty literal");
        assert!(parse_hex("0xg").is_err(), "no junk");
        assert!(parse_hex("-1").is_err());
    }

    #[test]
    fn parse_trace_range_shapes() {
        assert_eq!(
            parse_trace_range("0x4013f0:0x401420").unwrap(),
            TraceRange {
                start: Some(0x4013f0),
                end: Some(0x401420)
            }
        );
        assert_eq!(
            parse_trace_range(":0x401420").unwrap(),
            TraceRange {
                start: None,
                end: Some(0x401420)
            }
        );
        assert_eq!(
            parse_trace_range("0x4013f0").unwrap(),
            TraceRange {
                start: Some(0x4013f0),
                end: None
            }
        );
        assert_eq!(
            parse_trace_range("0x4013f0:").unwrap(),
            TraceRange {
                start: Some(0x4013f0),
                end: None
            }
        );
        assert!(parse_trace_range(":").is_err());
        assert!(parse_trace_range("0x4013f0:0xz").is_err());
        assert!(parse_trace_range("0xz").is_err());
    }

    #[test]
    fn validate_ranges_only_first_may_omit_start() {
        validate_ranges(&[TraceRange {
            start: None,
            end: Some(0x100),
        }])
        .unwrap();
        validate_ranges(&[
            TraceRange {
                start: Some(0x10),
                end: Some(0x20),
            },
            TraceRange {
                start: None,
                end: Some(0x40),
            },
        ])
        .unwrap_err();
        assert!(validate_ranges(&[]).is_err());
    }
}
