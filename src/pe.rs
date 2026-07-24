//! PE32 parsing — minimal surface needed by `winetrace`.
//!
//! We only care about one number: the entry-point **virtual
//! address** of the executable, i.e. `ImageBase +
//! AddressOfEntryPoint`. The original binary's entry is `0x63c947`;
//! the rewrite's entry is `0x4013f0` (`_WinMainCRTStartup`).
//!
//! The `object` crate does all the heavy lifting. We only verify the
//! file is a PE32 (the project only targets 32-bit binaries — there
//! is no PE64 path).

use std::path::Path;

use anyhow::{Context, Result};
use object::read::pe::{ImageOptionalHeader, PeFile32};
use object::File;

/// Compute the entry-point VA of a PE32 binary.
pub fn entry_va(path: &Path) -> Result<u64> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("failed to read PE file `{}`", path.display()))?;

    let file = File::parse(&bytes[..])
        .with_context(|| format!("`{}` is not a parseable object file", path.display()))?;

    let pe: &PeFile32<'_> = match &file {
        File::Pe32(pe) => pe,
        File::Pe64(_) => {
            anyhow::bail!("`{}` is PE64 (not supported — this project only targets PE32)", path.display())
        }
        _ => {
            anyhow::bail!("`{}` is not a PE binary", path.display())
        }
    };

    let opt_header = pe.nt_headers().optional_header;
    let entry_rva = opt_header.address_of_entry_point();
    let image_base = opt_header.image_base();

    if image_base == 0 && entry_rva == 0 {
        anyhow::bail!(
            "`{}` reports zero ImageBase / zero AddressOfEntryPoint — is this a real PE?",
            path.display()
        );
    }

    let va = image_base
        .checked_add(entry_rva as u64)
        .with_context(|| format!("PE `{}`: ImageBase + AddressOfEntryPoint overflowed", path.display()))?;

    Ok(va)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// Resolve the rewrite binary path that ships with the build tree.
    /// Returns None when the file isn't present (test is skipped).
    fn rewrite_binary() -> Option<PathBuf> {
        let candidates = [
            "/workdir/rungame/Patrizia3.exe",
            "/workdir/Patrizia3/src/Patrizia3.exe",
        ];
        candidates
            .iter()
            .map(PathBuf::from)
            .find(|p| p.exists())
    }

    #[test]
    fn entry_va_matches_known_rewrite() {
        let Some(p) = rewrite_binary() else {
            eprintln!("rewrite binary not present, skipping");
            return;
        };
        let va = entry_va(&p).expect("PE parse must succeed for rewrite binary");
        // The rewrite's _WinMainCRTStartup is at VA 0x4013f0
        // (image base 0x400000, entry RVA 0x13f0).
        assert_eq!(va, 0x4013f0, "rewrite entry VA mismatch");
    }
}
