//! Target-process identification.
//!
//! The PE basename is a mandatory parameter to `winetrace` (derived
//! from the positional `<BINARY>` argument, see `cli.rs`). At every
//! ptrace event, we read `/proc/<pid>/cmdline` and check whether any
//! argv component equals the basename.
//!
//! cmdline is set atomically by `execve` and never changes, so this
//! fires at the very first `PTRACE_EVENT_EXEC` -- before the wine
//! preloader has finished its import-resolution dance, and well
//! before the PE's WinMain/entry runs. That makes it safe to arm the
//! BP immediately: the `.text` page is already mapped by the
//! preloader during the exec transition, and if it isn't yet, the
//! per-event retry in `tracer::Tracer::arm_current_range` handles it.
//!
//! ## Why no other probes
//!
//! Earlier revisions of this code carried four extra probes
//! (`/proc/<pid>/comm`, `/proc/<pid>/exe`, `/proc/<pid>/maps`
//! head/tail + full scan) plus a probe-rejection filter that
//! explicitly dropped `Cmdline`/`Exe` matches on the rationale that
//! they would fire "too early". That filter was a workaround for a
//! non-existent failure mode -- the wineserver is not in winetrace's
//! ptree, so it cannot produce false-positive WaitStatuses. The five
//! probes and the rejection filter have been removed; cmdline is the
//! only thing we need.

use std::fs;

/// Returns true if any argv component of `/proc/<pid>/cmdline` is
/// the bare `basename` OR ends in `/{basename}`. cmdline is NUL-
/// separated argv; the final argv is NUL-terminated.
///
/// ## Why `/{basename}` suffix and not exact-match
///
/// When wine launches a PE binary, the `wine` process is replaced
/// by `wine-preloader` via `execve("/path/to/PE.exe", ...)`, and
/// argv[0] becomes the PE's full path (e.g.
/// `/workdir/rungame/Patrizia3.exe`), not just the basename.
/// Requiring exact-byte equality with `basename` would miss every
/// such invocation. Requiring only `contains(basename)` would
/// over-match (`XPatrizia3.exe` would falsely match `Patrizia3.exe`).
/// The safe match is: argv component equals `basename`, OR ends in
/// `/{basename}` (full path form), OR ends in `\x00{basename}` won't
/// happen since argv is NUL-separated.
///
/// Rejecting bare substring prevents false-positives on names that
/// happen to contain `Patrizia3.exe` somewhere (e.g. a screenshot
/// path like `/tmp/Patrizia3.exe-capture.png` -- that argv
/// component ends in `.png`, not in `/{basename}`).
pub fn cmdline_matches(pid: i32, basename: &str) -> bool {
    let path = format!("/proc/{pid}/cmdline");
    let Ok(data) = fs::read(&path) else {
        return false;
    };
    let basename_bytes = basename.as_bytes();
    let separator = b'/';
    for arg in data.split(|b| *b == 0).filter(|s| !s.is_empty()) {
        // exact match: arg == basename
        if arg == basename_bytes {
            return true;
        }
        // full-path match: arg ends with "/{basename}"
        if arg.len() > basename_bytes.len()
            && arg[arg.len() - basename_bytes.len() - 1] == separator
            && &arg[arg.len() - basename_bytes.len()..] == basename_bytes
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper: synthesize an argv byte buffer from a list of
    /// components (NUL-separated, NUL-terminated).
    fn cmdline_bytes(argv: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for a in argv {
            out.extend_from_slice(a.as_bytes());
            out.push(0);
        }
        // final NUL (kernel always appends one after the last argv)
        if !argv.is_empty() {
            out.push(0);
        }
        out
    }

    #[test]
    fn matches_bare_basename_in_argv() {
        let data = cmdline_bytes(&["wine", "Patrizia3.exe", "/nointro"]);
        assert!(argv_contains_basename(&data, "Patrizia3.exe"));
    }

    #[test]
    fn matches_full_path_in_argv() {
        // Wine's exec_wine_binary does execve("/full/path/to/PE.exe"),
        // so argv[0] is the full path. This is the rewrite case.
        let data = cmdline_bytes(&["/workdir/rungame/Patrizia3.exe", "/nointro"]);
        assert!(argv_contains_basename(&data, "Patrizia3.exe"));
    }

    #[test]
    fn rejects_substring_within_path() {
        // "XPatrizia3.exe" must NOT match "Patrizia3.exe".
        let data = cmdline_bytes(&["/workdir/XPatrizia3.exe", "/nointro"]);
        assert!(!argv_contains_basename(&data, "Patrizia3.exe"));
    }

    #[test]
    fn rejects_substring_within_component() {
        // "Patrizia3.exe.bak" must NOT match "Patrizia3.exe".
        let data = cmdline_bytes(&["Patrizia3.exe.bak", "/nointro"]);
        assert!(!argv_contains_basename(&data, "Patrizia3.exe"));
    }

    #[test]
    fn rejects_different_directory() {
        // The basename must appear as a complete filename component
        // (preceded by `/` or be the entire arg), not as a tail
        // inside a longer path that happens to end with the same
        // string. "/workdir/rungame/XPatrizia3.exe" must NOT match.
        let data = cmdline_bytes(&["/workdir/rungame/XPatrizia3.exe"]);
        assert!(!argv_contains_basename(&data, "Patrizia3.exe"));
    }

    #[test]
    fn empty_cmdline_returns_false() {
        let data = cmdline_bytes(&[]);
        assert!(!argv_contains_basename(&data, "Patrizia3.exe"));
    }

    #[test]
    fn handles_missing_proc() {
        assert!(!cmdline_matches(0, "anything.exe"));
    }

    // Extract the matching logic so the unit tests don't need a
    // live /proc/<pid>/cmdline.
    fn argv_contains_basename(data: &[u8], basename: &str) -> bool {
        let basename_bytes = basename.as_bytes();
        let separator = b'/';
        for arg in data.split(|b| *b == 0).filter(|s| !s.is_empty()) {
            if arg == basename_bytes {
                return true;
            }
            if arg.len() > basename_bytes.len()
                && arg[arg.len() - basename_bytes.len() - 1] == separator
                && &arg[arg.len() - basename_bytes.len()..] == basename_bytes
            {
                return true;
            }
        }
        false
    }
}