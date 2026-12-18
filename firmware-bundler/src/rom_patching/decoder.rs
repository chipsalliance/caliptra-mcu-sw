// Licensed under the Apache-2.0 license

//! A decoder for the control flow of RV32IMC code, for the post-link checks: jumps, calls,
//! branches, `mret`, and the `auipc`/`lui` pairs that form a call or an address. Every other
//! instruction, Zba/Zbb/Zbc/Zbs included, is [`Insn::Other`], of which only the length matters.

use std::collections::BTreeSet;

/// The return address register, `ra` (x1).
pub(crate) const RA: u8 = 1;

/// A decoded instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Insn {
    /// `jal`, `c.j` (`rd` = x0) or `c.jal` (`rd` = `ra`): jumps to its own address plus `offset`.
    Jal { rd: u8, offset: i32 },
    /// `jalr`, `c.jr` (`rd` = x0) or `c.jalr` (`rd` = `ra`): jumps to `rs1 + offset`.
    Jalr { rd: u8, rs1: u8, offset: i32 },
    /// One of the six conditional branches, `c.beqz` or `c.bnez`: may jump to its own address
    /// plus `offset`.
    Branch { offset: i32 },
    /// `auipc`: sets `rd` to its own address plus `imm`.
    Auipc { rd: u8, imm: i32 },
    /// `lui` or `c.lui`: sets `rd` to `imm`.
    Lui { rd: u8, imm: i32 },
    /// `addi`, `c.addi`, a load or a store: uses the address `rs1 + offset`.
    Offset { rs1: u8, offset: i32 },
    /// `mret`.
    Mret,
    /// Any other instruction.
    Other,
}

/// An instruction at an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Instruction {
    pub(crate) addr: u32,
    /// 2 or 4 bytes.
    pub(crate) len: u32,
    pub(crate) insn: Insn,
}

/// Where an instruction, or an `auipc` pair, makes the code go or point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RefKind {
    /// A jump to `target`: a call if `link` (it writes a return address), else a jump or tail
    /// call. `jal` and its compressed forms, or an `auipc` or `lui` + `jalr` pair.
    Jump { target: u32, link: bool },
    /// A conditional branch to `target`.
    Branch { target: u32 },
    /// The address `target`, computed by an `auipc` or `lui` + `addi`, load or store pair.
    Address { target: u32 },
    /// A return, `jalr x0, 0(ra)`.
    Return,
    /// A `jalr` whose target is not resolved: a call through a register if `link`, else a jump
    /// through a register.
    Indirect { link: bool },
    /// `mret`, which jumps to `mepc`.
    Mret,
}

/// A reference from the instruction at `from`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Reference {
    pub(crate) from: u32,
    pub(crate) kind: RefKind,
}

/// Returns the length in bytes of the instruction whose first halfword is `half`: 4 if its low two
/// bits are set, else 2 (compressed). RV32IMC has no longer instructions.
pub(crate) fn insn_len(half: u16) -> u32 {
    if half & 0b11 == 0b11 {
        4
    } else {
        2
    }
}

/// Decodes the instruction in `word` (little-endian, low halfword first). For a compressed
/// instruction only the low halfword is used.
pub(crate) fn decode(word: u32) -> Insn {
    if insn_len(word as u16) == 2 {
        decode_compressed(word & 0xffff)
    } else {
        decode_32(word)
    }
}

/// Decodes the code in `bytes`, which starts at `addr`, front to back. A final instruction cut off
/// by the end of `bytes` is left out.
pub(crate) fn decode_all(addr: u32, bytes: &[u8]) -> Vec<Instruction> {
    let mut insns = Vec::new();
    let mut offset = 0;
    while offset + 2 <= bytes.len() {
        let half = u16::from_le_bytes([bytes[offset], bytes[offset + 1]]);
        let len = insn_len(half);
        let Some(insn_bytes) = bytes.get(offset..offset + len as usize) else {
            break;
        };
        let mut word = [0; 4];
        word[..insn_bytes.len()].copy_from_slice(insn_bytes);
        insns.push(Instruction {
            addr: addr.wrapping_add(offset as u32),
            len,
            insn: decode(u32::from_le_bytes(word)),
        });
        offset += len as usize;
    }
    insns
}

/// Returns the references of `insns`, which are consecutive instructions.
///
/// An `auipc`, `lui` or `c.lui` is resolved with the next instruction if that one uses its result
/// (as `call`, `tail`, `la` and `medlow` addresses are emitted): with a `jalr` it is a
/// [`RefKind::Jump`], with an `addi`, load or store a [`RefKind::Address`]. Otherwise a `jalr` it
/// feeds is [`RefKind::Indirect`]. A second entry at the `jalr` also produces
/// an indirect reference, since that path skips the instruction setting its base.
pub(crate) fn references(
    insns: &[Instruction],
    entries: impl Iterator<Item = u32>,
) -> Vec<Reference> {
    let mut refs = Vec::new();
    let mut paired_jalrs = Vec::new();
    let mut i = 0;
    while i < insns.len() {
        let Instruction { addr, len, insn } = insns[i];
        let target = |offset: i32| addr.wrapping_add_signed(offset);
        let kind = match insn {
            Insn::Jal { rd, offset } => Some(RefKind::Jump {
                target: target(offset),
                link: rd != 0,
            }),
            Insn::Branch { offset } => Some(RefKind::Branch {
                target: target(offset),
            }),
            Insn::Jalr { rd, rs1, offset } => Some(if rd == 0 && rs1 == RA && offset == 0 {
                RefKind::Return
            } else {
                RefKind::Indirect { link: rd != 0 }
            }),
            Insn::Auipc { rd, imm } | Insn::Lui { rd, imm } => {
                let base = match insn {
                    Insn::Auipc { .. } => target(imm),
                    _ => imm as u32,
                };
                let next = insns.get(i + 1).filter(|next| next.addr == addr + len);
                let pair = match next.map(|next| next.insn) {
                    Some(Insn::Jalr {
                        rd: link_rd,
                        rs1,
                        offset,
                    }) if rs1 == rd => Some(RefKind::Jump {
                        target: base.wrapping_add_signed(offset) & !1,
                        link: link_rd != 0,
                    }),
                    Some(Insn::Offset { rs1, offset }) if rs1 == rd => Some(RefKind::Address {
                        target: base.wrapping_add_signed(offset),
                    }),
                    _ => None,
                };
                if let Some(kind) = pair {
                    if let RefKind::Jump { link, .. } = kind {
                        paired_jalrs.push((addr + len, link));
                    }
                    refs.push(Reference { from: addr, kind });
                    i += 2;
                    continue;
                }
                None
            }
            Insn::Mret => Some(RefKind::Mret),
            Insn::Offset { .. } | Insn::Other => None,
        };
        if let Some(kind) = kind {
            refs.push(Reference { from: addr, kind });
        }
        i += 1;
    }
    // Collect targets after resolving all pairs so this includes backward branches
    // and jumps made by other pairs. Keep the resolved fall-through path as well.
    let targets: BTreeSet<_> = entries
        .chain(refs.iter().filter_map(|r| match r.kind {
            RefKind::Branch { target } | RefKind::Jump { target, .. } => Some(target),
            _ => None,
        }))
        .collect();
    for (from, link) in paired_jalrs {
        if targets.contains(&from) {
            refs.push(Reference {
                from,
                kind: RefKind::Indirect { link },
            });
        }
    }
    refs
}

fn decode_32(w: u32) -> Insn {
    let rd = ((w >> 7) & 0x1f) as u8;
    let rs1 = ((w >> 15) & 0x1f) as u8;
    let funct3 = (w >> 12) & 0b111;
    let i_imm = (w as i32) >> 20;
    match w & 0x7f {
        0x6f => Insn::Jal {
            rd,
            offset: j_imm(w),
        },
        0x67 if funct3 == 0 => Insn::Jalr {
            rd,
            rs1,
            offset: i_imm,
        },
        // beq, bne, blt, bge, bltu, bgeu; funct3 2 and 3 are reserved.
        0x63 if funct3 != 2 && funct3 != 3 => Insn::Branch { offset: b_imm(w) },
        0x17 => Insn::Auipc {
            rd,
            imm: (w & 0xffff_f000) as i32,
        },
        0x37 => Insn::Lui {
            rd,
            imm: (w & 0xffff_f000) as i32,
        },
        // addi
        0x13 if funct3 == 0 => Insn::Offset { rs1, offset: i_imm },
        // Loads.
        0x03 => Insn::Offset { rs1, offset: i_imm },
        // Stores.
        0x23 => Insn::Offset {
            rs1,
            offset: ((w as i32) >> 25) << 5 | ((w >> 7) & 0x1f) as i32,
        },
        0x73 if w == 0x3020_0073 => Insn::Mret,
        _ => Insn::Other,
    }
}

fn decode_compressed(h: u32) -> Insn {
    match (h & 0b11, h >> 13) {
        // c.addi: rd is also rs1. A zero register or immediate is a nop or hint.
        (0b01, 0b000) => {
            let rs1 = ((h >> 7) & 0x1f) as u8;
            let offset = sign_extend(((h >> 12) & 1) << 5 | ((h >> 2) & 0x1f), 6);
            if rs1 == 0 || offset == 0 {
                Insn::Other
            } else {
                Insn::Offset { rs1, offset }
            }
        }
        // c.jal (RV32 only) and c.j.
        (0b01, 0b001) => Insn::Jal {
            rd: RA,
            offset: cj_imm(h),
        },
        (0b01, 0b101) => Insn::Jal {
            rd: 0,
            offset: cj_imm(h),
        },
        // c.beqz and c.bnez.
        (0b01, 0b110 | 0b111) => Insn::Branch { offset: cb_imm(h) },
        // c.lui: rd is not x0 or sp (that is c.addi16sp), and the immediate is not zero (reserved).
        // imm[17] in bit 12, imm[16:12] in bits 6:2.
        (0b01, 0b011) => {
            let rd = ((h >> 7) & 0x1f) as u8;
            let imm = sign_extend(((h >> 12) & 1) << 17 | ((h >> 2) & 0x1f) << 12, 18);
            if rd != 0 && rd != 2 && imm != 0 {
                Insn::Lui { rd, imm }
            } else {
                Insn::Other
            }
        }
        // c.jr (bit 12 clear) and c.jalr (bit 12 set): rs2 is zero and rs1 is not. The other
        // encodings of this group are c.mv, c.add and c.ebreak.
        (0b10, 0b100) => {
            let rs1 = ((h >> 7) & 0x1f) as u8;
            if (h >> 2) & 0x1f == 0 && rs1 != 0 {
                let rd = if h & (1 << 12) != 0 { RA } else { 0 };
                Insn::Jalr { rd, rs1, offset: 0 }
            } else {
                Insn::Other
            }
        }
        _ => Insn::Other,
    }
}

/// Sign-extends the low `bits` bits of `value`.
fn sign_extend(value: u32, bits: u32) -> i32 {
    let shift = 32 - bits;
    ((value << shift) as i32) >> shift
}

/// The offset of `jal`: imm[20|10:1|11|19:12] in bits 31:12.
fn j_imm(w: u32) -> i32 {
    let imm = ((w >> 31) & 1) << 20
        | ((w >> 21) & 0x3ff) << 1
        | ((w >> 20) & 1) << 11
        | ((w >> 12) & 0xff) << 12;
    sign_extend(imm, 21)
}

/// The offset of a branch: imm[12|10:5] in bits 31:25, imm[4:1|11] in bits 11:7.
fn b_imm(w: u32) -> i32 {
    let imm = ((w >> 31) & 1) << 12
        | ((w >> 25) & 0x3f) << 5
        | ((w >> 8) & 0xf) << 1
        | ((w >> 7) & 1) << 11;
    sign_extend(imm, 13)
}

/// The offset of `c.j` and `c.jal`: imm[11|4|9:8|10|6|7|3:1|5] in bits 12:2.
fn cj_imm(h: u32) -> i32 {
    let imm = ((h >> 12) & 1) << 11
        | ((h >> 11) & 1) << 4
        | ((h >> 9) & 0b11) << 8
        | ((h >> 8) & 1) << 10
        | ((h >> 7) & 1) << 6
        | ((h >> 6) & 1) << 7
        | ((h >> 3) & 0b111) << 1
        | ((h >> 2) & 1) << 5;
    sign_extend(imm, 12)
}

/// The offset of `c.beqz` and `c.bnez`: imm[8|4:3] in bits 12:10, imm[7:6|2:1|5] in bits 6:2.
fn cb_imm(h: u32) -> i32 {
    let imm = ((h >> 12) & 1) << 8
        | ((h >> 10) & 0b11) << 3
        | ((h >> 5) & 0b11) << 6
        | ((h >> 3) & 0b11) << 1
        | ((h >> 2) & 1) << 5;
    sign_extend(imm, 9)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn references(insns: &[Instruction]) -> Vec<Reference> {
        super::references(insns, std::iter::empty())
    }

    // The instruction words below are from `riscv64-unknown-elf-objdump -d` of the emulator ROM
    // ELF built with `cargo xtask rom-build` (`latest`), at the address in each comment. Register
    // numbers: ra 1, t0 5, t1 6, a0 10, a2 12, a5 15, s2 18.

    /// Decodes `word` at `addr` and returns the target of its jump or branch.
    fn target(addr: u32, word: u32) -> u32 {
        match decode(word) {
            Insn::Jal { offset, .. } | Insn::Branch { offset } => addr.wrapping_add_signed(offset),
            insn => panic!("{word:#x} decoded as {insn:?}"),
        }
    }

    #[test]
    fn lengths() {
        assert_eq!(insn_len(0x8082), 2); // ret (c.jr ra)
        assert_eq!(insn_len(0x0000), 2); // c.unimp, the linker's padding
        assert_eq!(insn_len(0x80e7), 4); // low half of `jalr 722(ra)`
        assert_eq!(insn_len(0x0073), 4); // low half of `mret`
    }

    #[test]
    fn jal() {
        // 8000010c: 6b9080ef  jal ra,80008fc4 <exception_handler>
        assert_eq!(
            decode(0x6b90_80ef),
            Insn::Jal {
                rd: RA,
                offset: 0x8eb8
            }
        );
        // 80000048: ff5ff06f  j 8000003c <copy_bss>
        assert_eq!(decode(0xff5f_f06f), Insn::Jal { rd: 0, offset: -12 });
        assert_eq!(target(0x8000_0048, 0xff5f_f06f), 0x8000_003c);
    }

    #[test]
    fn jalr() {
        // 800047d6: 2d2080e7  jalr 722(ra)
        assert_eq!(
            decode(0x2d20_80e7),
            Insn::Jalr {
                rd: RA,
                rs1: RA,
                offset: 722
            }
        );
        // 80008dc2: bda30067  jr -1062(t1)
        assert_eq!(
            decode(0xbda3_0067),
            Insn::Jalr {
                rd: 0,
                rs1: 6,
                offset: -1062
            }
        );
    }

    #[test]
    fn branches() {
        // 80000160: 007e0863  beq t3,t2,80000170
        assert_eq!(target(0x8000_0160, 0x007e_0863), 0x8000_0170);
        // 80000416: fd8d8de3  beq s11,s8,800003f0
        assert_eq!(target(0x8000_0416, 0xfd8d_8de3), 0x8000_03f0);
        // 8000041a: 080d9163  bnez s11,8000049c (bne s11,zero)
        assert_eq!(target(0x8000_041a, 0x080d_9163), 0x8000_049c);
    }

    #[test]
    fn compressed_jumps() {
        // 8000029e: a025  j 800002c6 (c.j)
        assert_eq!(
            decode(0xa025),
            Insn::Jal {
                rd: 0,
                offset: 0x28
            }
        );
        // 8000007c: 2a75  jal 80000238 <main> (c.jal)
        assert_eq!(
            decode(0x2a75),
            Insn::Jal {
                rd: RA,
                offset: 0x1bc
            }
        );
        // 800012be: 8602  jr a2 (c.jr)
        assert_eq!(
            decode(0x8602),
            Insn::Jalr {
                rd: 0,
                rs1: 12,
                offset: 0
            }
        );
        // 8000124a: 9902  jalr s2 (c.jalr)
        assert_eq!(
            decode(0x9902),
            Insn::Jalr {
                rd: RA,
                rs1: 18,
                offset: 0
            }
        );
        // c.mv, c.add and c.ebreak share the c.jr and c.jalr opcode.
        // 80002c62: 8532  mv a0,a2 (c.mv); 80007262: 9532  add a0,a0,a2 (c.add);
        // 9002  ebreak (c.ebreak, from riscv64-unknown-elf-as).
        assert_eq!(decode(0x8532), Insn::Other);
        assert_eq!(decode(0x9532), Insn::Other);
        assert_eq!(decode(0x9002), Insn::Other);
    }

    #[test]
    fn compressed_branches() {
        // 800002f2: ce91  beqz a3,8000030e
        assert_eq!(target(0x8000_02f2, 0xce91), 0x8000_030e);
        // 80000532: fae5  bnez a3,80000522
        assert_eq!(target(0x8000_0532, 0xfae5), 0x8000_0522);
    }

    #[test]
    fn address_forming_and_other() {
        // 80000000: d0003197  auipc gp,0xd0003
        assert_eq!(
            decode(0xd000_3197),
            Insn::Auipc {
                rd: 3,
                imm: 0xd000_3000_u32 as i32
            }
        );
        // 80000014: 1c028293  addi t0,t0,448
        assert_eq!(
            decode(0x1c02_8293),
            Insn::Offset {
                rs1: 5,
                offset: 448
            }
        );
        // 80000140: 0042a303  lw t1,4(t0)
        assert_eq!(decode(0x0042_a303), Insn::Offset { rs1: 5, offset: 4 });
        // 800004d8: fea7ac23  sw a0,-8(a5)
        assert_eq!(
            decode(0xfea7_ac23),
            Insn::Offset {
                rs1: 15,
                offset: -8
            }
        );
        // 80000190: 30200073  mret
        assert_eq!(decode(0x3020_0073), Insn::Mret);
        // 80000018: 30529073  csrw mtvec,t0; and the c.unimp (zero) padding.
        assert_eq!(decode(0x3052_9073), Insn::Other);
        assert_eq!(decode(0x0000), Insn::Other);
    }

    #[test]
    fn lui_and_compressed_lui() {
        // 800001f4: 000803b7  lui t2,0x80
        assert_eq!(
            decode(0x0008_03b7),
            Insn::Lui {
                rd: 7,
                imm: 0x80000
            }
        );
        // 800005ac: 80000537  lui a0,0x80000
        assert_eq!(
            decode(0x8000_0537),
            Insn::Lui {
                rd: 10,
                imm: 0x8000_0000_u32 as i32
            }
        );
        // 800006c4: 6525  lui a0,0x9 (c.lui)
        assert_eq!(
            decode(0x6525),
            Insn::Lui {
                rd: 10,
                imm: 0x9000
            }
        );
        // 80005cca: 7541  lui a0,0xffff0 (c.lui, negative)
        assert_eq!(
            decode(0x7541),
            Insn::Lui {
                rd: 10,
                imm: 0xffff_0000_u32 as i32
            }
        );
        // c.addi16sp shares the c.lui opcode with rd = sp. 80000244: 7139  addi sp,sp,-64
        assert_eq!(decode(0x7139), Insn::Other);
    }

    #[test]
    fn resolves_compressed_addi() {
        // 80000238: 1141  addi sp,sp,-16 (c.addi)
        assert_eq!(
            decode(0x1141),
            Insn::Offset {
                rs1: 2,
                offset: -16
            }
        );
        // RV32IMC assembler: lui a0,0x80000; c.addi a0,16
        let code = [
            Instruction {
                addr: 0,
                len: 4,
                insn: decode(0x8000_0537),
            },
            Instruction {
                addr: 4,
                len: 2,
                insn: decode(0x0541),
            },
        ];
        assert_eq!(
            references(&code),
            [Reference {
                from: 0,
                kind: RefKind::Address {
                    target: 0x8000_0010
                },
            }]
        );
    }

    #[test]
    fn branch_into_jalr_leaves_an_indirect_jump() {
        // RV32IMC assembler: bne a1,a2,1f; auipc t0,0; 1: jalr zero,12(t0)
        let at = |addr, word| Instruction {
            addr,
            len: 4,
            insn: decode(word),
        };
        let code = [at(6, 0x00c5_9463), at(10, 0x0000_0297), at(14, 0x00c2_8067)];
        let refs = references(&code);
        assert!(
            refs.contains(&Reference {
                from: 14,
                kind: RefKind::Indirect { link: false },
            }),
            "{refs:?}"
        );
    }

    #[test]
    fn resolves_lui_pairs() {
        let at = |addr, len, word| Instruction {
            addr,
            len,
            insn: decode(word),
        };
        // 800005ac: 80000537  lui a0,0x80000
        // 800005b0: 1d050513  addi a0,a0,464  # 800001d0
        assert_eq!(
            references(&[
                at(0x8000_05ac, 4, 0x8000_0537),
                at(0x8000_05b0, 4, 0x1d05_0513)
            ]),
            [Reference {
                from: 0x8000_05ac,
                kind: RefKind::Address {
                    target: 0x8000_01d0
                }
            }]
        );
        // 8000079e: 50003537  lui a0,0x50003
        // 800007a2: f2c52503  lw a0,-212(a0)  # 50002f2c
        assert_eq!(
            references(&[
                at(0x8000_079e, 4, 0x5000_3537),
                at(0x8000_07a2, 4, 0xf2c5_2503)
            ]),
            [Reference {
                from: 0x8000_079e,
                kind: RefKind::Address {
                    target: 0x5000_2f2c
                }
            }]
        );
        // A c.lui pair: 800006c4: 6525  lui a0,0x9, then `addi a0,a0,448` (1c050513, as
        // `1c028293` above with a0) and `jalr 722(a0)` (2d250067 as `jalr 722(ra)` above).
        assert_eq!(
            references(&[at(0x8000_06c4, 2, 0x6525), at(0x8000_06c6, 4, 0x1c05_0513)]),
            [Reference {
                from: 0x8000_06c4,
                kind: RefKind::Address { target: 0x91c0 }
            }]
        );
        assert_eq!(
            references(&[at(0x8000_06c4, 2, 0x6525), at(0x8000_06c6, 4, 0x2d25_0067)]),
            [Reference {
                from: 0x8000_06c4,
                kind: RefKind::Jump {
                    target: 0x92d2,
                    link: false
                }
            }]
        );
        // 800004ca: b01bf6b7  lui a3,0xb01bf, then 800004ce: 0157a023  sw s5,0(a5): the store
        // does not use a3, so there is no reference.
        assert_eq!(
            references(&[
                at(0x8000_04ca, 4, 0xb01b_f6b7),
                at(0x8000_04ce, 4, 0x0157_a023)
            ]),
            []
        );
    }

    #[test]
    fn decodes_mixed_lengths_in_order() {
        // 800047d2: 00002097  auipc ra,0x2
        // 800047d6: 2d2080e7  jalr 722(ra)  # 80006aa4
        // then a `ret` (8082, as at 800002c0), then the first half of a 32-bit instruction.
        let bytes = [
            0x97, 0x20, 0x00, 0x00, 0xe7, 0x80, 0x20, 0x2d, 0x82, 0x80, 0x97, 0x20,
        ];
        let insns = decode_all(0x8000_47d2, &bytes);
        assert_eq!(
            insns.iter().map(|i| (i.addr, i.len)).collect::<Vec<_>>(),
            [(0x8000_47d2, 4), (0x8000_47d6, 4), (0x8000_47da, 2)]
        );
        assert_eq!(
            references(&insns),
            [
                Reference {
                    from: 0x8000_47d2,
                    kind: RefKind::Jump {
                        target: 0x8000_6aa4,
                        link: true
                    }
                },
                Reference {
                    from: 0x8000_47da,
                    kind: RefKind::Return
                }
            ]
        );
    }

    #[test]
    fn resolves_auipc_pairs() {
        let at = |addr, insn| Instruction { addr, len: 4, insn };
        // 80008dbe: ffffc317  auipc t1,0xffffc
        // 80008dc2: bda30067  jr -1062(t1)  # 80004998
        let tail = [
            at(0x8000_8dbe, decode(0xffff_c317)),
            at(0x8000_8dc2, decode(0xbda3_0067)),
        ];
        assert_eq!(
            references(&tail),
            [Reference {
                from: 0x8000_8dbe,
                kind: RefKind::Jump {
                    target: 0x8000_4998,
                    link: false
                }
            }]
        );
        // 80000010: 00000297  auipc t0,0x0
        // 80000014: 1c028293  addi t0,t0,448  # 800001d0
        let la = [
            at(0x8000_0010, decode(0x0000_0297)),
            at(0x8000_0014, decode(0x1c02_8293)),
        ];
        assert_eq!(
            references(&la),
            [Reference {
                from: 0x8000_0010,
                kind: RefKind::Address {
                    target: 0x8000_01d0
                }
            }]
        );
        // An `auipc` whose result the next instruction does not use leaves the `jalr` indirect.
        let apart = [
            at(0x8000_8dbe, decode(0xffff_c317)),
            at(0x8000_8dc2, decode(0x0000_0013)), // nop
            at(0x8000_8dc6, decode(0xbda3_0067)),
        ];
        assert_eq!(
            references(&apart),
            [Reference {
                from: 0x8000_8dc6,
                kind: RefKind::Indirect { link: false }
            }]
        );
    }
}
