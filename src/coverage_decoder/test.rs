use crate::coverage_decoder::InstructionClass;
use crate::packet::mode::{self, AddressingMode, ModeExec};
use crate::packet::psb::{Psb, PsbEnd};
use crate::packet::tip::IpBytes;
use crate::packet::tnt::TntShort;
use crate::{PtCoverageDecoderBuilder, PtImage};
use core::mem;
use iced_x86::{Code, Encoder, Instruction, Register};

mod packet_generation;

/// A tnt cache hit must decode to the same coverage as a cold run.
///
/// Only bites without `retc`, the tnt cache is not read otherwise.
#[test]
fn tnt_cache_replay_matches_cold_decode() {
    const BASE: u64 = 0x1000;
    const TIP_TARGET: u64 = 0x1010;

    // A buggy replay resumes at 0x1006, past the indirect jump, instead of at `TIP_TARGET`:
    // the two paths must hit different map entries, or the test cannot tell them apart.
    let mut bin = vec![0x90; 0x20];
    let mut asm = |address: u64, instruction: Instruction| {
        let mut encoder = Encoder::new(64);
        encoder.encode(&instruction, address).unwrap();
        let encoded = encoder.take_buffer();
        let offset = (address - BASE) as usize;
        bin[offset..offset + encoded.len()].copy_from_slice(&encoded);
    };
    let je = |target| Instruction::with_branch(Code::Je_rel8_64, target).unwrap();
    let jmp_rax = || Instruction::with1(Code::Jmp_rm64, Register::RAX).unwrap();

    asm(0x1000, je(0x1004)); // consumes a tnt bit
    asm(0x1004, jmp_rax()); // indirect, binds to the tip that follows the tnt
    asm(0x1006, je(0x100c)); // fall-through past the indirect, must never be executed
    asm(0x100c, jmp_rax());
    asm(TIP_TARGET, je(0x101a)); // where execution really continues

    let mut trace = Psb::CONTENT.to_vec();
    trace.extend_from_slice(&[mode::B0, ModeExec::B1 | AddressingMode::_64 as u8]);
    trace.push(IpBytes::_64 as u8 | 0x1d); // fup
    trace.extend_from_slice(&BASE.to_le_bytes());
    trace.extend_from_slice(&[Psb::B0, PsbEnd::B1]);
    trace.push(TntShort::new(&[true, true]).raw);
    trace.push(IpBytes::_64 as u8 | 0x0d); // tip
    trace.extend_from_slice(&TIP_TARGET.to_le_bytes());

    let images = [PtImage::new(&bin, BASE)];
    let decode = |warm_up: bool| {
        let mut cov_dec = PtCoverageDecoderBuilder::default().images(&images).build();
        if warm_up {
            cov_dec.coverage(&trace, &mut vec![0u8; 1024]).unwrap();
        }
        let mut coverage = vec![0u8; 1024];
        cov_dec.coverage(&trace, &mut coverage).unwrap();
        coverage
    };

    assert_eq!(decode(false), decode(true));
}

#[test]
fn caches_are_cleared_on_addressing_mode_change() {
    const BASE: u64 = 0x1000;

    // The jump is assembled as a 64-bit `jmp 0x100c`. When decoded in 16-bit mode, its
    // first three bytes instead form `jmp 0x100a`. The conditional branches at those
    // targets have different taken edges.
    let mut encoder = Encoder::new(64);
    encoder
        .encode(
            &Instruction::with_branch(Code::Jmp_rel32_64, BASE + 0x0c).unwrap(),
            BASE,
        )
        .unwrap();
    let nop = Instruction::with(Code::Nopd);
    for address in BASE + 5..BASE + 0x0a {
        encoder.encode(&nop, address).unwrap();
    }
    encoder
        .encode(
            &Instruction::with_branch(Code::Je_rel8_64, BASE + 0x10).unwrap(),
            BASE + 0x0a,
        )
        .unwrap();
    encoder
        .encode(
            &Instruction::with_branch(Code::Je_rel8_64, BASE + 0x12).unwrap(),
            BASE + 0x0c,
        )
        .unwrap();
    let bin = encoder.take_buffer();

    let trace = |addressing_mode| {
        let mut trace = Psb::CONTENT.to_vec();
        trace.extend_from_slice(&[mode::B0, ModeExec::B1 | addressing_mode as u8]);
        trace.push(IpBytes::_64 as u8 | 0x1d); // FUP
        trace.extend_from_slice(&BASE.to_le_bytes());
        trace.extend_from_slice(&[Psb::B0, PsbEnd::B1]);
        trace.push(TntShort::new(&[true]).raw);
        trace
    };

    let trace16 = trace(AddressingMode::_16);
    let trace64 = trace(AddressingMode::_64);
    let images = [PtImage::new(&bin, BASE)];

    let mut warm_decoder = PtCoverageDecoderBuilder::default().images(&images).build();
    warm_decoder
        .coverage(&trace16, &mut vec![0u8; 65_536])
        .unwrap();

    let mut warmed_coverage = vec![0u8; 65_536];
    warm_decoder
        .coverage(&trace64, &mut warmed_coverage)
        .unwrap();

    let mut cold_coverage = vec![0u8; 65_536];
    PtCoverageDecoderBuilder::default()
        .images(&images)
        .build()
        .coverage(&trace64, &mut cold_coverage)
        .unwrap();

    let nonzero_indexes = |coverage: &[u8]| {
        coverage
            .iter()
            .enumerate()
            .filter_map(|(index, &entry)| (entry != 0).then_some(index))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        nonzero_indexes(&warmed_coverage),
        nonzero_indexes(&cold_coverage),
    );
}

#[test]
fn instruction_from_u16_works() {
    for i in Code::Add_rm8_r8 as u16..=Code::VEX_Vsm3rnds2_xmm_xmm_xmmm128_imm8 as u16 {
        let code: Code = unsafe { mem::transmute(i) };

        // Ignore IA-64 leftovers
        if matches!(
            code,
            Code::Jmpe_disp16 | Code::Jmpe_disp32 | Code::Jmpe_rm16 | Code::Jmpe_rm32
        ) {
            continue;
        }

        // Ignore not Intel stuff (AMD SVM, Cyryx, ...)
        if matches!(
            code,
            Code::Vmrunw
                | Code::Vmrund
                | Code::Vmrunq
                | Code::Vmmcall
                | Code::Skinit
                | Code::Vmgexit
                | Code::Smint
                | Code::Dmint
                | Code::Rdm
                | Code::Smint_0F7E
                | Code::Altinst
                | Code::Vmgexit_F2
        ) {
            continue;
        }

        // Ignore mvex
        if matches!(
            code,
            Code::VEX_KNC_Jkzd_kr_rel8_64
                | Code::VEX_KNC_Jknzd_kr_rel8_64
                | Code::VEX_KNC_Jkzd_kr_rel32_64
                | Code::VEX_KNC_Jknzd_kr_rel32_64
        ) {
            continue;
        }

        // todo: SMM stuff
        if matches!(code, Code::Rsm) {
            continue;
        }

        //todo: TDX stuff
        if matches!(code, Code::Tdcall | Code::Seamret | Code::Seamcall) {
            continue;
        }

        let mut instruction = Instruction::new();
        instruction.set_code(code);
        assert_eq!(
            InstructionClass::from(&instruction),
            class_from_instruction_raw(&instruction),
            "{i} - {code:?}"
        );
    }
}

const fn class_from_instruction_raw(instruction: &Instruction) -> InstructionClass {
    use Code::*;
    match instruction.code() {
        // PTI_INST_CALL_FFr2 indirect
        Call_rm16 | Call_rm32 | Call_rm64 => InstructionClass::CallIndirect,
        // PTI_INST_CALL_E8 direct
        Call_rel16 | Call_rel32_32 | Call_rel32_64 => InstructionClass::CallDirect,
        // 0x7x PTI_INST_JCC direct
        Jo_rel8_16 | Jo_rel8_32 | Jo_rel8_64 |
        Jno_rel8_16 | Jno_rel8_32 | Jno_rel8_64 |
        Jb_rel8_16 | Jb_rel8_32 | Jb_rel8_64 |
        Jae_rel8_16 | Jae_rel8_32 | Jae_rel8_64 |
        Je_rel8_16 | Je_rel8_32 | Je_rel8_64 |
        Jne_rel8_16 | Jne_rel8_32 | Jne_rel8_64 |
        Jbe_rel8_16 | Jbe_rel8_32 | Jbe_rel8_64 |
        Ja_rel8_16 | Ja_rel8_32 | Ja_rel8_64 |
        Js_rel8_16 | Js_rel8_32 | Js_rel8_64 |
        Jns_rel8_16 | Jns_rel8_32 | Jns_rel8_64 |
        Jp_rel8_16 | Jp_rel8_32 | Jp_rel8_64 |
        Jnp_rel8_16 | Jnp_rel8_32 | Jnp_rel8_64 |
        Jl_rel8_16 | Jl_rel8_32 | Jl_rel8_64 |
        Jge_rel8_16 | Jge_rel8_32 | Jge_rel8_64 |
        Jle_rel8_16 | Jle_rel8_32 | Jle_rel8_64 |
        Jg_rel8_16 | Jg_rel8_32 | Jg_rel8_64 |
        Jne_rel16 |
        // 0x80 PTI_INST_JCC direct
        Jo_rel16 | Jo_rel32_32 | Jo_rel32_64 |
        Jno_rel16 | Jno_rel32_32 | Jno_rel32_64 |
        Jb_rel16 | Jb_rel32_32 | Jb_rel32_64 |
        Jae_rel16 | Jae_rel32_32 | Jae_rel32_64 |
        Je_rel16 | Je_rel32_32 | Je_rel32_64 |
        Jne_rel32_32 | Jne_rel32_64 |
        Jbe_rel16 | Jbe_rel32_32 | Jbe_rel32_64 |
        Ja_rel16 | Ja_rel32_32 | Ja_rel32_64 |
        Js_rel16 | Js_rel32_32 | Js_rel32_64 |
        Jns_rel16 | Jns_rel32_32 | Jns_rel32_64 |
        Jp_rel16 | Jp_rel32_32 | Jp_rel32_64 |
        Jnp_rel16 | Jnp_rel32_32 | Jnp_rel32_64 |
        Jl_rel16 | Jl_rel32_32 | Jl_rel32_64 |
        Jge_rel16 | Jge_rel32_32 | Jge_rel32_64 |
        Jle_rel16 | Jle_rel32_32 | Jle_rel32_64 |
        Jg_rel16 | Jg_rel32_32 | Jg_rel32_64 |
        // 0xe3 PTI_INST_JrCXZ direct
        Jcxz_rel8_16 | Jcxz_rel8_32 | Jecxz_rel8_16 | Jecxz_rel8_32 |
        Jecxz_rel8_64 | Jrcxz_rel8_16 | Jrcxz_rel8_64 |
        // 0xe0 PTI_INST_LOOPNE direct
        Loopne_rel8_16_CX | Loopne_rel8_16_ECX | Loopne_rel8_16_RCX |
        Loopne_rel8_32_CX | Loopne_rel8_32_ECX | Loopne_rel8_64_ECX |
        Loopne_rel8_64_RCX |
        // 0xe1 PTI_INST_LOOPE direct
        Loope_rel8_16_CX | Loope_rel8_16_ECX | Loope_rel8_16_RCX |
        Loope_rel8_32_CX | Loope_rel8_32_ECX | Loope_rel8_64_ECX |
        Loope_rel8_64_RCX |
        // 0xe2 PTI_INST_LOOP direct
        Loop_rel8_16_CX | Loop_rel8_16_ECX | Loop_rel8_16_RCX |
        Loop_rel8_32_CX | Loop_rel8_32_ECX | Loop_rel8_64_ECX |
        Loop_rel8_64_RCX => InstructionClass::CondBranch,
        // ptic_far_call
        // PTI_INST_CALL_9A
        Call_ptr1616 | Call_ptr1632 |
        // PTI_INST_CALL_FFr3
        Call_m1616 | Call_m1632 | Call_m1664 |
        // 0xCD PTI_INST_INT
        Int_imm8 |
        // 0xCC PTI_INST_INT3
        Int3 |
        // 0xCE PTI_INST_INTO
        Into |
        // 0xF1 PTI_INST_INT1
        Int1 |
        // 0x0f 0x05 PTI_INST_SYSCALL
        Syscall |
        // 0x0f 0x34 SYSENTER
        Sysenter |
        // PTI_INST_VMCALL
        Vmcall |
        Ud1_r16_rm16 | Ud0_r16_rm16 | Ud1_r32_rm32 | Ud1_r64_rm64 | Ud0_r32_rm32 | Ud2 |
        Ud0_r64_rm64 | Ud0
            => InstructionClass::FarCall,
        // PTI_INST_JMP_FFr5
        Jmp_m1616 | Jmp_m1632 | Jmp_m1664 |
        // PTI_INST_JMP_EA
        Jmp_ptr1616 | Jmp_ptr1632 => InstructionClass::FarJump,
        // PTI_INST_IRET
        Iretd | Iretw | Iretq |
        // PTI_INST_RET_CB
        Retfd | Retfw | Retfq |
        // PTI_INST_RET_CA
        Retfd_imm16 | Retfw_imm16 | Retfq_imm16 |
        // PTI_INST_SYSEXIT
        Sysexitd | Sysexitq |
        // PTI_INST_SYSRET
        Sysretd | Sysretq |
        // PTI_INST_VMLAUNCH
        Vmlaunch |
        // PTI_INST_VMRESUME
        Vmresume |
        // PTI_INST_UIRET
        Uiret |
        // PTI_INST_ERETS
        Erets |
        // PTI_INST_ERETU
        Eretu => InstructionClass::FarReturn,
        // PTI_INST_JMP_FFr4 indirect
        Jmp_rm16 | Jmp_rm32 | Jmp_rm64 => InstructionClass::JumpIndirect,
        // PTI_INST_JMP_E9 direct
        Jmp_rel16 | Jmp_rel32_32 | Jmp_rel32_64 |
        // PTI_INST_JMP_EB direct
        // todo: when iced_x86 will introduce APX (https://en.wikipedia.org/wiki/X86#APX) and REX2
        // support, also check for what in libipt they call PTI_INST_JMPABS direct but behaves like an indirect jump according to libipt
        Jmp_rel8_16 | Jmp_rel8_32 | Jmp_rel8_64 => InstructionClass::JumpDirect,
        // PTI_INST_MOV_CR3
        Mov_cr_r64 | Mov_cr_r32 if matches!(instruction.op0_register(), Register::CR3) => InstructionClass::MovCr3,
        // 0xC3 PTI_INST_RET_C3
        Retnd | Retnq | Retnw |
        // 0xC2 PTI_INST_RET_C2
        Retnd_imm16 | Retnq_imm16 | Retnw_imm16 => InstructionClass::Return,
        _ => InstructionClass::Other
    }
}
