//! Static inspection of the binary under test.

use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result};
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader, PeFile, PeFile32, PeFile64};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Elf,
    Pe,
    Other,
}

pub fn kind(path: &Path) -> Result<Kind> {
    let mut magic = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(4).read_to_end(&mut magic))
        .with_context(|| format!("cannot read `{}`", path.display()))?;
    Ok(match magic.as_slice() {
        b"\x7fELF" => Kind::Elf,
        [b'M', b'Z', ..] => Kind::Pe,
        _ => Kind::Other,
    })
}

/// `AddressOfEntryPoint` of a PE32 or PE32+ file.
pub fn pe_entry_rva(path: &Path) -> Result<u64> {
    fn entry<H: ImageNtHeaders>(pe: &PeFile<H>) -> u32 {
        pe.nt_headers().optional_header().address_of_entry_point()
    }
    let bytes = std::fs::read(path).with_context(|| format!("cannot read `{}`", path.display()))?;
    let rva = match PeFile32::parse(&*bytes) {
        Ok(pe) => entry(&pe),
        Err(_) => entry(&PeFile64::parse(&*bytes).with_context(|| format!("`{}` is not a PE file", path.display()))?),
    };
    anyhow::ensure!(rva != 0, "`{}` has no entry point", path.display());
    Ok(rva.into())
}
