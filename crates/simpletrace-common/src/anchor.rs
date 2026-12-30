//! The parts of `module!0xOFFSET` and `module!symbol` anchors.

use std::path::Path;

use anyhow::{Context, Result};
use object::{Object, ObjectSegment, ObjectSymbol};

/// Hex with a mandatory `0x` prefix; there is no decimal fallback.
pub fn parse_hex(s: &str) -> Result<u64, String> {
    let digits =
        s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).ok_or_else(|| format!("missing `0x` prefix in `{s}`"))?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid hex literal `{s}`"));
    }
    u64::from_str_radix(digits, 16).map_err(|e| format!("`{s}`: {e}"))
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
