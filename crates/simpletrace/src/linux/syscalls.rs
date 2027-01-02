//! The system calls that the tracer has to treat specially.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// May change the memory map.
    Map,
    /// Sets the signal mask.
    Mask,
    /// Waits with another signal mask.
    Wait,
}

/// mmap, munmap, mremap in either syscall ABI. The two number spaces are not
/// told apart: a false positive only costs a re-read of the map.
pub fn is_map(nr: u64) -> bool {
    matches!(nr as u32, 9 | 11 | 25 | 90 | 91 | 163 | 192)
}

pub fn classify(nr: u64, abi64: bool) -> Option<Kind> {
    match (nr as u32, abi64) {
        _ if is_map(nr) => Some(Kind::Map),
        // rt_sigprocmask, rt_sigreturn; sigprocmask, sigreturn
        (14 | 15, true) | (175 | 173 | 126 | 119, false) => Some(Kind::Mask),
        // rt_sigsuspend, pselect6, ppoll, epoll_pwait, epoll_pwait2; sigsuspend, *_time64
        (130 | 270 | 271 | 281 | 441, true) | (72 | 179 | 308 | 309 | 319 | 413 | 414 | 441, false) => Some(Kind::Wait),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_by_abi() {
        assert_eq!(classify(9, true), Some(Kind::Map));
        assert_eq!(classify(14, true), Some(Kind::Mask));
        assert_eq!(classify(14, false), None);
        assert_eq!(classify(173, false), Some(Kind::Mask));
        assert_eq!(classify(271, true), Some(Kind::Wait));
    }
}
