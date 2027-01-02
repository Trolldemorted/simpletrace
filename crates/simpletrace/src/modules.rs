//! Map of the file-backed images in the target's address space.
//!
//! One entry per loaded image, not per mapping. The extent comes from the
//! image's own headers where possible: wine can only mmap page-aligned PE
//! sections, and copies all others into anonymous memory, so for a typical
//! mingw-built exe only the header page is file-backed and `.text` is not.

use anyhow::Result;
use simpletrace_common::anchor::symbol_offset;
use simpletrace_common::Target;

use crate::cli::Anchor;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    /// Basename of the mapped file.
    pub name: String,
    pub base: u64,
    pub size: u64,
    /// File offset of the start of the view.
    pub offset: u64,
    pub path: String,
}

impl Module {
    fn contains(&self, addr: u64) -> bool {
        addr >= self.base && addr - self.base < self.size
    }
}

#[derive(Debug, Default)]
pub struct ModuleMap {
    modules: Vec<Module>,
    /// Mapped, but not part of any module.
    #[cfg(target_os = "linux")]
    anonymous: Vec<(u64, u64)>,
}

#[cfg(target_os = "linux")]
impl ModuleMap {
    /// Read the map of a stopped tracee.
    pub fn read(pid: i32) -> std::io::Result<Self> {
        let maps = std::fs::read(format!("/proc/{pid}/maps"))?;
        let read = |addr, size| crate::linux::ptrace::read_uint(pid, addr, size);
        Ok(Self::build(&String::from_utf8_lossy(&maps), |base| image_size(base, read)))
    }

    fn build(maps: &str, image_size: impl Fn(u64) -> Option<u64>) -> Self {
        let mut map = Self::default();
        for (start, end, offset, path) in maps.lines().filter_map(parse_line) {
            if map.find(start).is_some_and(|m| path.is_none_or(|p| p == m.path)) {
                continue;
            }
            let Some(path) = path else {
                map.anonymous.push((start, end));
                continue;
            };
            // Adjacent views of one file that has no image header.
            if let Some(last) = map.modules.last_mut() {
                let adjacent = last.base + last.size == start && last.offset + last.size == offset;
                if adjacent && last.path == path {
                    last.size += end - start;
                    continue;
                }
            }
            let image = if offset == 0 { image_size(start) } else { None };
            map.modules.push(Module {
                name: path.rsplit('/').next().unwrap_or(path).to_string(),
                base: start,
                size: image.unwrap_or(0).max(end - start),
                offset,
                path: path.to_string(),
            });
        }
        map
    }

    /// Whether `addr` was mapped, by a module or otherwise, when this was read.
    pub fn knows(&self, addr: u64) -> bool {
        self.find(addr).is_some() || self.anonymous.iter().any(|&(s, e)| (s..e).contains(&addr))
    }

    /// Modules in `self` that are not in `other`.
    pub fn minus<'a>(&'a self, other: &'a ModuleMap) -> impl Iterator<Item = &'a Module> {
        self.modules.iter().filter(|m| !other.modules.contains(m))
    }
}

/// Windows reports every change.
#[cfg(windows)]
impl ModuleMap {
    pub fn add(&mut self, module: Module) {
        self.modules.push(module);
    }

    pub fn remove(&mut self, base: u64) -> Option<Module> {
        let index = self.modules.iter().position(|m| m.base == base)?;
        Some(self.modules.remove(index))
    }
}

impl ModuleMap {
    fn find(&self, addr: u64) -> Option<&Module> {
        self.modules.iter().rev().find(|m| m.contains(addr))
    }

    pub fn target(&self, addr: u64) -> Target {
        match self.find(addr) {
            Some(m) => Target::Module { module: m.name.clone(), offset: addr - m.base },
            None => Target::Raw { raw: addr },
        }
    }

    /// The loaded image with this basename.
    pub fn image(&self, name: &str) -> Option<&Module> {
        let find = |same: fn(&str, &str) -> bool| self.modules.iter().find(|m| m.offset == 0 && same(&m.name, name));
        // Windows file names are case-insensitive.
        find(|a, b| a == b).or_else(|| find(str::eq_ignore_ascii_case))
    }

    /// The anchor's current address; None while its module is not mapped.
    pub fn resolve(&self, anchor: &Anchor) -> Result<Option<u64>> {
        let (name, offset) = match anchor {
            Anchor::Abs(addr) => return Ok(Some(*addr)),
            Anchor::First => unreachable!("validated to be the first START"),
            Anchor::Module { name, offset } => (name, Some(*offset)),
            Anchor::Symbol { name, .. } => (name, None),
        };
        let Some(module) = self.image(name) else { return Ok(None) };
        let offset = match (offset, anchor) {
            (None, Anchor::Symbol { symbol, .. }) => symbol_offset(module.path.as_ref(), symbol)?,
            (offset, _) => offset.unwrap_or(0),
        };
        Ok(module.base.checked_add(offset))
    }
}

/// `start-end perms offset dev inode path` -> (start, end, offset, file path)
#[cfg(target_os = "linux")]
fn parse_line(line: &str) -> Option<(u64, u64, u64, Option<&str>)> {
    let mut rest = line;
    let mut field = || {
        rest = rest.trim_start();
        let (f, r) = rest.split_once(' ').unwrap_or((rest, ""));
        rest = r;
        f
    };
    let (range, _perms, offset, _dev, _inode) = (field(), field(), field(), field(), field());
    let (start, end) = range.split_once('-')?;
    let hex = |s| u64::from_str_radix(s, 16).ok();
    let path = rest.trim_start();
    let path = path.strip_suffix(" (deleted)").unwrap_or(path);
    // `[heap]`, `[stack]` and the like are not modules, but the kernel's code is.
    let module = path.starts_with('/') || ["[vdso]", "[vsyscall]"].contains(&path);
    Some((hex(start)?, hex(end)?, hex(offset)?, module.then_some(path)))
}

/// In-memory size of the PE or ELF image loaded at `base`.
pub fn image_size(base: u64, read: impl Fn(u64, usize) -> Option<u64>) -> Option<u64> {
    let at = |offset: u64, size| read(base.checked_add(offset)?, size);
    if at(0, 2)? == 0x5a4d {
        let pe = at(0x3c, 4)?;
        return if at(pe, 4)? == 0x4550 { at(pe + 0x50, 4) } else { None };
    }
    if at(0, 4)? != 0x464c_457f {
        return None;
    }
    // Offsets of e_phoff, e_phentsize, e_phnum, p_vaddr, p_memsz and the word size.
    let (phoff, entsize, phnum, vaddr, memsz, word) = match at(4, 1)? {
        1 => (0x1c, 0x2a, 0x2c, 0x08, 0x14, 4),
        2 => (0x20, 0x36, 0x38, 0x10, 0x28, 8),
        _ => return None,
    };
    let (phoff, entsize, phnum) = (at(phoff, word)?, at(entsize, 2)?, at(phnum, 2)?);
    let (mut low, mut high) = (u64::MAX, 0);
    for i in 0..phnum {
        let header = phoff.checked_add(i * entsize)?;
        if at(header, 4)? == 1 {
            let start = at(header + vaddr, word)?;
            low = low.min(start & !0xfff);
            high = high.max(start.checked_add(at(header + memsz, word)?)?.checked_add(0xfff)? & !0xfff);
        }
    }
    high.checked_sub(low)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    const MAPS: &str = "\
00400000-00401000 r--p 00000000 08:01 1    /g/My Game.exe
00401000-00500000 r-xp 00000000 00:00 0
00500000-00510000 rw-p 00000000 00:00 0
00600000-00601000 r--p 00000000 08:01 2    /usr/share/x.nls
00601000-00602000 rw-p 00001000 08:01 2    /usr/share/x.nls
7f0000000000-7f0000001000 r-xp 00000000 00:00 0    [vdso]
";

    #[test]
    fn classifies_addresses() {
        // The image extends over the anonymous .text but ends before 0x500000.
        let map = ModuleMap::build(MAPS, |base| (base == 0x400000).then_some(0x100000));
        let exe = |offset| Target::Module { module: "My Game.exe".into(), offset };
        assert_eq!(map.target(0x400000), exe(0));
        assert_eq!(map.target(0x401234), exe(0x1234));
        assert_eq!(map.target(0x500000), Target::Raw { raw: 0x500000 });
        assert_eq!(map.target(0x601004), Target::Module { module: "x.nls".into(), offset: 0x1004 });
        assert_eq!(map.target(0x7f0000000010), Target::Module { module: "[vdso]".into(), offset: 0x10 });
        assert!(map.knows(0x7f0000000010) && !map.knows(0x10));
        assert_eq!(map.image("My Game.exe").map(|m| m.base), Some(0x400000));
        assert_eq!(map.image("my game.EXE").map(|m| m.base), Some(0x400000));
        assert_eq!(map.minus(&ModuleMap::default()).count(), 3);
        assert_eq!(map.minus(&map).count(), 0);
    }
}
