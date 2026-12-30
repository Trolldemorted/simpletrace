//! Static inspection of the binary under test.

use std::io::Read;
use std::path::Path;

use anyhow::{bail, Context, Result};
use object::read::pe::{ImageOptionalHeader, PeFile32};
use object::{Object, ObjectSegment, ObjectSymbol};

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

/// Offset of a symbol from the load base of a PE or ELF image.
pub fn symbol_offset(path: &Path, symbol: &str) -> Result<u64> {
    let bytes = std::fs::read(path).with_context(|| format!("cannot read `{}`", path.display()))?;
    let file = object::File::parse(&*bytes).with_context(|| format!("cannot parse `{}`", path.display()))?;
    let export = || file.exports().ok()?.into_iter().find(|e| e.name() == symbol.as_bytes()).map(|e| e.address());
    let address = file
        .symbols()
        .chain(file.dynamic_symbols())
        .find(|s| s.is_definition() && s.name() == Ok(symbol))
        .map(|s| s.address())
        .or_else(export)
        .with_context(|| format!("no symbol `{symbol}` in `{}`", path.display()))?;
    let base = match file.relative_address_base() {
        // ELF: the image is loaded from the page of its lowest segment.
        0 => file.segments().map(|s| s.address() & !0xfff).min().unwrap_or(0),
        base => base,
    };
    address.checked_sub(base).context("symbol lies below the image base")
}
