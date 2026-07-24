//! x86 opcode classification for the call/ret tracer.
//!
//! On each single-step trap we read 1-2 bytes at RIP and emit a row:
//!
//! | First byte | Second byte          | OpKind     |
//! |------------|----------------------|------------|
//! | `0xE8`     | (don't care)         | `Call`     | direct near call
//! | `0xFF`     | `modrm` with `reg=2` | `CallInd`  | indirect call
//! | `0xC3`     | (don't care)         | `Ret`      | near ret
//! | `0xC2`     | (don't care)         | `RetN`     | near ret with imm16 pop
//!
//! Anything else is `None` and is skipped (no row emitted).
//!
//! The 0xFF/reg=2 check: `modrm.reg = (modrm >> 3) & 7`; `reg=2` is
//! the CALL opcode extension, so indirect JMP (`reg=4`) and PUSH
//! (`reg=6`) are filtered out.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpKind {
    Call,
    CallInd,
    Ret,
    RetN,
}

/// Classify the instruction at `rip` given the first two bytes.
///
/// `byte0` is the byte at RIP; `byte1` is the byte at RIP+1 (the
/// ModR/M byte for `0xFF` instructions, irrelevant for the others).
/// Returns `None` for any instruction we don't care about.
pub fn classify(byte0: u8, byte1: u8) -> Option<OpKind> {
    match byte0 {
        0xE8 => Some(OpKind::Call),
        0xFF => {
            // CALL / JMP / PUSH group 5: reg field selects the op.
            // reg = 2 → CALL r/m32 (indirect).
            let reg = (byte1 >> 3) & 0b111;
            if reg == 2 {
                Some(OpKind::CallInd)
            } else {
                None
            }
        }
        0xC3 => Some(OpKind::Ret),
        0xC2 => Some(OpKind::RetN),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_direct_call() {
        assert_eq!(classify(0xE8, 0x00), Some(OpKind::Call));
        assert_eq!(classify(0xE8, 0xFF), Some(OpKind::Call));
    }

    #[test]
    fn classify_indirect_call_via_ff_reg2() {
        // ModR/M = 0b_mod_rrr_rmm. reg=2 (CALL), mod=11 (register),
        // r/m=0 (EAX) → 0b11_010_000 = 0xD0.
        assert_eq!(classify(0xFF, 0xD0), Some(OpKind::CallInd));
        // reg=2, mod=00, r/m=2 ([EDX]) → 0b00_010_010 = 0x12.
        assert_eq!(classify(0xFF, 0x12), Some(OpKind::CallInd));
        // reg=4 (JMP) is NOT a call.
        assert_eq!(classify(0xFF, 0xE0), None);
        // reg=6 (PUSH) is NOT a call.
        assert_eq!(classify(0xFF, 0xF0), None);
    }

    #[test]
    fn classify_ret() {
        assert_eq!(classify(0xC3, 0x00), Some(OpKind::Ret));
        assert_eq!(classify(0xC2, 0x00), Some(OpKind::RetN));
    }

    #[test]
    fn classify_uninteresting() {
        assert_eq!(classify(0x90, 0x00), None); // NOP
        assert_eq!(classify(0xEB, 0xFE), None); // JMP short
        assert_eq!(classify(0x55, 0x00), None); // PUSH EBP
    }
}
