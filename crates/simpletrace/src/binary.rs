//! Static inspection of the binary under test.

use std::io::Read;
use std::path::Path;

use anyhow::{bail, Context, Result};
use object::read::pe::{ImageOptionalHeader, PeFile32};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Elf,
    Pe,
    Other,
}

pub fn kind(path: &Path) -> std::io::Result<Kind> {
    let mut magic = Vec::new();
    std::fs::File::open(path)?.take(4).read_to_end(&mut magic)?;
    Ok(match magic.as_slice() {
        b"\x7fELF" => Kind::Elf,
        [b'M', b'Z', ..] => Kind::Pe,
        _ => Kind::Other,
    })
}

/// `AddressOfEntryPoint` of a PE32 file.
pub fn pe_entry_rva(path: &Path) -> Result<u64> {
    let bytes = std::fs::read(path).with_context(|| format!("cannot read `{}`", path.display()))?;
    let pe = PeFile32::parse(&*bytes).with_context(|| format!("`{}` is not a PE32 file", path.display()))?;
    match pe.nt_headers().optional_header.address_of_entry_point() {
        0 => bail!("`{}` has no entry point", path.display()),
        rva => Ok(rva.into()),
    }
}
