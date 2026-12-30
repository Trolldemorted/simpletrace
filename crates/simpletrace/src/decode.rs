//! Classification of the instruction at the instruction pointer and resolution
//! of its destination, before it executes.

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use libc::user_regs_struct;

#[derive(Debug, PartialEq, Eq)]
pub enum Op {
    Call {
        dest: Option<u64>,
    },
    CallInd {
        via: String,
        dest: Option<u64>,
    },
    /// `ret_to` is None if the stack is unreadable.
    Ret {
        ret_to: Option<u64>,
        imm: bool,
    },
    /// A system call that may change the memory map.
    MapSyscall,
    /// A system call that sets the signal mask.
    MaskSyscall,
    /// A system call that waits with another signal mask.
    WaitSyscall,
    /// `pushf`; `next` is the address of the following instruction.
    PushFlags {
        next: u64,
    },
}

/// mmap, munmap, mremap in either syscall ABI. The two number spaces are not
/// told apart: a false positive only costs a re-read of the map.
pub fn is_map_syscall(nr: u64) -> bool {
    matches!(nr as u32, 9 | 11 | 25 | 90 | 91 | 163 | 192)
}

/// `read(addr, size)` reads a little-endian integer from the tracee.
pub fn decode(regs: &user_regs_struct, code: &[u8], read: impl Fn(u64, usize) -> Option<u64>) -> Option<Op> {
    // Decided per instruction: wow64 processes switch between both modes.
    let bits = if regs.cs == 0x23 { 32 } else { 64 };
    let word = bits as usize / 8;
    let insn = Decoder::with_ip(bits, code, regs.rip, DecoderOptions::NONE).decode();

    match insn.mnemonic() {
        Mnemonic::Call if insn.is_call_near() => Some(Op::Call { dest: Some(insn.near_branch_target()) }),
        Mnemonic::Call if insn.is_call_near_indirect() => Some(match insn.op0_kind() {
            OpKind::Register => Op::CallInd {
                via: format!("{:?}", insn.op0_register()).to_lowercase(),
                dest: register(regs, insn.op0_register()),
            },
            _ => {
                let slot = operand_address(regs, &insn);
                Op::CallInd {
                    via: slot.map_or("unknown".into(), |a| format!("0x{a:x}")),
                    dest: slot.and_then(|a| read(a, word)),
                }
            }
        }),
        Mnemonic::Ret => {
            let sp = if bits == 32 { regs.rsp as u32 as u64 } else { regs.rsp };
            Some(Op::Ret { ret_to: read(sp, word), imm: insn.op_count() == 1 })
        }
        Mnemonic::Pushf | Mnemonic::Pushfd | Mnemonic::Pushfq => Some(Op::PushFlags { next: insn.next_ip() }),
        Mnemonic::Syscall => syscall(regs.rax, bits == 64),
        Mnemonic::Sysenter => syscall(regs.rax, false),
        Mnemonic::Int if insn.immediate8() == 0x80 => syscall(regs.rax, false),
        _ => None,
    }
}

fn syscall(nr: u64, abi64: bool) -> Option<Op> {
    match (nr as u32, abi64) {
        _ if is_map_syscall(nr) => Some(Op::MapSyscall),
        // rt_sigprocmask, rt_sigreturn; sigprocmask, sigreturn
        (14 | 15, true) | (175 | 173 | 126 | 119, false) => Some(Op::MaskSyscall),
        // rt_sigsuspend, pselect6, ppoll, epoll_pwait, epoll_pwait2; sigsuspend, *_time64
        (130 | 270 | 271 | 281 | 441, true) | (72 | 179 | 308 | 309 | 319 | 413 | 414 | 441, false) => {
            Some(Op::WaitSyscall)
        }
        _ => None,
    }
}

fn operand_address(regs: &user_regs_struct, insn: &Instruction) -> Option<u64> {
    insn.virtual_address(0, 0, |reg, _, _| match reg {
        Register::FS => Some(regs.fs_base),
        Register::GS => Some(regs.gs_base),
        r if r.is_segment_register() => Some(0),
        r => register(regs, r),
    })
}

fn register(regs: &user_regs_struct, reg: Register) -> Option<u64> {
    let full = match reg.full_register() {
        Register::RAX => regs.rax,
        Register::RBX => regs.rbx,
        Register::RCX => regs.rcx,
        Register::RDX => regs.rdx,
        Register::RSI => regs.rsi,
        Register::RDI => regs.rdi,
        Register::RBP => regs.rbp,
        Register::RSP => regs.rsp,
        Register::R8 => regs.r8,
        Register::R9 => regs.r9,
        Register::R10 => regs.r10,
        Register::R11 => regs.r11,
        Register::R12 => regs.r12,
        Register::R13 => regs.r13,
        Register::R14 => regs.r14,
        Register::R15 => regs.r15,
        _ => return None,
    };
    match reg.size() {
        8 => Some(full),
        4 => Some(full as u32 as u64),
        2 => Some(full as u16 as u64),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regs(cs: u64) -> user_regs_struct {
        let mut r: user_regs_struct = unsafe { std::mem::zeroed() };
        (r.cs, r.rip, r.rsp) = (cs, 0x1000, 0x8000);
        (r.rax, r.rcx, r.r10, r.fs_base) = (0x2000, 4, 0xa000, 0x7000_0000);
        r
    }

    /// Memory where every readable address holds address + 1.
    fn run(cs: u64, code: &[u8]) -> Option<Op> {
        decode(&regs(cs), code, |a, _| (a != 0xdead).then_some(a + 1))
    }

    fn ind(via: &str, dest: Option<u64>) -> Option<Op> {
        Some(Op::CallInd { via: via.into(), dest })
    }

    #[test]
    fn direct_calls() {
        assert_eq!(run(0x23, &[0xe8, 0x10, 0, 0, 0]), Some(Op::Call { dest: Some(0x1015) }));
        assert_eq!(run(0x33, &[0xe8, 0xfb, 0xff, 0xff, 0xff]), Some(Op::Call { dest: Some(0x1000) }));
        // `addr32 call`, produced by linker relaxation, is one byte longer.
        assert_eq!(run(0x33, &[0x67, 0xe8, 0x10, 0, 0, 0]), Some(Op::Call { dest: Some(0x1016) }));
    }

    #[test]
    fn indirect_calls() {
        assert_eq!(run(0x23, &[0xff, 0xd0]), ind("eax", Some(0x2000)));
        assert_eq!(run(0x33, &[0x41, 0xff, 0xd2]), ind("r10", Some(0xa000)));
        // [disp32] is absolute in 32-bit mode and rip-relative in 64-bit mode.
        assert_eq!(run(0x23, &[0xff, 0x15, 0, 0x30, 0, 0]), ind("0x3000", Some(0x3001)));
        assert_eq!(run(0x33, &[0xff, 0x15, 0, 0x30, 0, 0]), ind("0x4006", Some(0x4007)));
        // [eax+ecx*4+8]
        assert_eq!(run(0x23, &[0xff, 0x54, 0x88, 8]), ind("0x2018", Some(0x2019)));
        // fs:[0xc0]
        assert_eq!(run(0x23, &[0x64, 0xff, 0x15, 0xc0, 0, 0, 0]), ind("0x700000c0", Some(0x700000c1)));
        // Unreadable slot.
        assert_eq!(run(0x23, &[0xff, 0x15, 0xad, 0xde, 0, 0]), ind("0xdead", None));
    }

    #[test]
    fn returns() {
        assert_eq!(run(0x23, &[0xc3]), Some(Op::Ret { ret_to: Some(0x8001), imm: false }));
        assert_eq!(run(0x23, &[0xf3, 0xc3]), Some(Op::Ret { ret_to: Some(0x8001), imm: false }));
        assert_eq!(run(0x23, &[0xc2, 8, 0]), Some(Op::Ret { ret_to: Some(0x8001), imm: true }));
    }

    #[test]
    fn pushf() {
        assert_eq!(run(0x23, &[0x9c]), Some(Op::PushFlags { next: 0x1001 }));
    }

    #[test]
    fn syscalls() {
        assert_eq!(syscall(9, true), Some(Op::MapSyscall));
        assert_eq!(syscall(14, true), Some(Op::MaskSyscall));
        assert_eq!(syscall(14, false), None);
        assert_eq!(syscall(173, false), Some(Op::MaskSyscall));
        assert_eq!(syscall(271, true), Some(Op::WaitSyscall));
    }

    #[test]
    fn everything_else_is_ignored() {
        // jmp eax, push eax, nop, jmp short, truncated call
        for code in [&[0xff, 0xe0][..], &[0xff, 0xf0], &[0x90], &[0xeb, 0xfe], &[0xe8, 0]] {
            assert_eq!(run(0x23, code), None);
        }
    }
}
