//! Target-process identification in wine mode, by the basename of the PE under
//! test.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Match {
    No,
    /// Names the PE in an argument, but is not wine: maybe a wrapper script
    /// (`xvfb-run wine game.exe`) that will start it.
    Wrapper,
    /// wine, running the PE.
    Program,
}

pub fn classify(pid: i32, basename: &str) -> Match {
    let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else { return Match::No };
    let wine = std::fs::read_link(format!("/proc/{pid}/exe"))
        .is_ok_and(|exe| exe.file_name().is_some_and(|n| n.as_encoded_bytes().starts_with(b"wine")));
    match (wine, argv_matches(&cmdline, basename, wine)) {
        (_, false) => Match::No,
        (false, true) => Match::Wrapper,
        (true, true) => Match::Program,
    }
}

/// Whether `cmdline` names the PE: as the program that wine runs, or anywhere.
/// `wine cmd /c game.exe` is not the game yet; that will be a child process.
fn argv_matches(cmdline: &[u8], basename: &str, wine: bool) -> bool {
    // Unix or Windows path; compared like Windows does.
    let name = |arg: &[u8]| {
        let start = arg.iter().rposition(|b| b"/\\".contains(b)).map_or(0, |i| i + 1);
        arg[start..].to_ascii_lowercase()
    };
    let basename = basename.to_ascii_lowercase().into_bytes();
    let stem = basename.strip_suffix(b".exe").unwrap_or(&basename);
    let mut args = cmdline.split(|&b| b == 0).map(name);
    if !wine {
        return args.any(|arg| arg == basename);
    }
    // argv is `wine-preloader /usr/bin/wine game.exe ...` at first; wine then
    // removes itself from it. `wine game` works, too.
    args.find(|arg| !arg.starts_with(b"wine") || arg.ends_with(b".exe") || arg == stem)
        .is_some_and(|arg| arg == basename || arg == stem)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_whole_file_names_only() {
        for hit in ["sh\0wine\0Game.exe\0/nointro\0", "/g/Game.exe\0/nointro\0", "sh\0C:\\g\\GAME.EXE\0"] {
            assert!(argv_matches(hit.as_bytes(), "Game.exe", false), "{hit:?}");
        }
        for miss in ["", "/g/XGame.exe\0", "XGame.exe\0", "Game.exe.bak\0", "/tmp/Game.exe-1.png\0"] {
            assert!(!argv_matches(miss.as_bytes(), "Game.exe", false), "{miss:?}");
            assert!(!argv_matches(miss.as_bytes(), "Game.exe", true), "{miss:?}");
        }
        assert_eq!(classify(0, "Game.exe"), Match::No);
    }

    #[test]
    fn wine_must_run_the_program_itself() {
        for hit in
            ["wine\0./game.exe\0", "/w/wine-preloader\0/w/wine\0Z:\\g\\Game.exe\0-x\0", "Game.exe\0", "wine\0game\0"]
        {
            assert!(argv_matches(hit.as_bytes(), "Game.exe", true), "{hit:?}");
        }
        for miss in [
            "wine\0cmd\0/c\0Game.exe\0",
            "C:\\windows\\system32\\start.exe\0Game.exe\0",
            "wine\0winecfg.exe\0Game.exe\0",
        ] {
            assert!(!argv_matches(miss.as_bytes(), "Game.exe", true), "{miss:?}");
        }
        assert!(argv_matches(b"wine\0winemine.exe\0", "winemine.exe", true));
    }
}
