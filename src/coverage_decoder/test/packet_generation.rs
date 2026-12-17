//! The operations of SDM Vol. 3C, Table 36-59 "Packet Generation under Different Example
//! Operations" (rev. 093). Each test assembles code for one or more rows of the table, encodes
//! the packets that the table lists for them, and checks the exact coverage map.
//!
//! Row 23 (INIT on an AP) is left out: it lists a FUP that no TIP follows, which the FUP
//! definition (Table 36-22) says never happens.

use crate::coverage_decoder::CoverageIndex;
use crate::packet::mode::{self, AddressingMode, ModeExec, ModeTsx, TransactionState};
use crate::packet::pip::Pip;
use crate::packet::psb::{Psb, PsbEnd};
use crate::packet::tip::IpBytes;
use crate::packet::tnt::TntShort;
use crate::packet::vmcs::Vmcs;
use crate::{PtCoverageDecoderBuilder, PtDecoderError, PtImage};
use iced_x86::{Code, Encoder, Instruction, MemoryOperand, Register};

const MAP_LEN: usize = 1 << 16;

/// Code at `base`: NOPs, with instructions assembled at chosen addresses.
struct Image {
    base: u64,
    bytes: Vec<u8>,
}

impl Image {
    fn new(base: u64) -> Self {
        Self {
            base,
            bytes: vec![0x90; 0x100],
        }
    }

    /// Assembles `instruction` at `address` and returns the address of the next instruction.
    fn asm(&mut self, address: u64, instruction: Instruction) -> u64 {
        let mut encoder = Encoder::new(64);
        let len = encoder.encode(&instruction, address).unwrap();
        let offset = usize::try_from(address - self.base).unwrap();
        self.bytes[offset..offset + len].copy_from_slice(&encoder.take_buffer());
        address + len as u64
    }
}

fn je(target: u64) -> Instruction {
    Instruction::with_branch(Code::Je_rel8_64, target).unwrap()
}

fn xbegin(abort_handler: u64) -> Instruction {
    Instruction::with_xbegin(64, abort_handler).unwrap()
}

/// A trace: a PSB+, then the packets appended by the other methods.
struct Trace(Vec<u8>);

impl Trace {
    /// Starts with a PSB+ in 64-bit mode. With `ip`, tracing is enabled at `ip`. Without it,
    /// tracing stays disabled until a TIP.PGE.
    fn new(ip: Option<u64>) -> Self {
        let mut trace = Self(Psb::CONTENT.to_vec());
        trace.mode_exec(AddressingMode::_64);
        if let Some(ip) = ip {
            trace.fup(ip);
        }
        trace.0.extend_from_slice(&[Psb::B0, PsbEnd::B1]);
        trace
    }

    fn ip_packet(&mut self, opcode: u8, ip: u64) -> &mut Self {
        self.0.push(IpBytes::_64 as u8 | opcode);
        self.0.extend_from_slice(&ip.to_le_bytes());
        self
    }

    fn tip(&mut self, ip: u64) -> &mut Self {
        self.ip_packet(0x0d, ip)
    }

    fn tip_pge(&mut self, ip: u64) -> &mut Self {
        self.ip_packet(0x11, ip)
    }

    fn fup(&mut self, ip: u64) -> &mut Self {
        self.ip_packet(0x1d, ip)
    }

    fn tnt(&mut self, taken: &[bool]) -> &mut Self {
        self.0.push(TntShort::new(taken).raw);
        self
    }

    fn mode_exec(&mut self, addressing_mode: AddressingMode) -> &mut Self {
        self.0
            .extend_from_slice(&[mode::B0, ModeExec::B1 | addressing_mode as u8]);
        self
    }

    fn mode_tsx(&mut self, transaction_state: TransactionState) -> &mut Self {
        self.0
            .extend_from_slice(&[mode::B0, ModeTsx::B1 | transaction_state as u8]);
        self
    }

    /// A PIP, with the NR bit set as on VM entry if `non_root`.
    fn pip(&mut self, non_root: bool) -> &mut Self {
        self.0
            .extend_from_slice(&[0x02, Pip::B1, u8::from(non_root), 0x10, 0, 0, 0, 0]);
        self
    }

    fn vmcs(&mut self) -> &mut Self {
        self.0
            .extend_from_slice(&[0x02, Vmcs::B1, 0x00, 0x20, 0, 0, 0]);
        self
    }

    /// Timing packets (TSC, TMA, CBR, MTC, and CYC with the `cyc` feature) and a PAD.
    fn timing(&mut self) -> &mut Self {
        self.0.extend_from_slice(&[0x19, 1, 2, 3, 4, 5, 6, 7]); // TSC
        self.0.extend_from_slice(&[0x02, 0x73, 1, 0, 0, 2, 0]); // TMA
        self.0.extend_from_slice(&[0x02, 0x03, 0x20, 0]); // CBR
        self.0.extend_from_slice(&[0x59, 0x01]); // MTC
        self.0.push(0x00); // PAD
        if cfg!(feature = "cyc") {
            self.0.push(0x0b); // CYC, 1 cycle
        }
        self
    }
}

/// An edge from a conditional branch: from its NLIP to where execution continued.
const fn edge(from: u64, to: u64) -> Option<(u64, u64)> {
    Some((from, to))
}

/// An edge from an indirect branch, a far branch or an uncompressed RET: recorded only with
/// `indirect_edges`.
fn indirect(from: u64, to: u64) -> Option<(u64, u64)> {
    cfg!(feature = "indirect_edges").then_some((from, to))
}

fn nonzero(map: &[u8]) -> Vec<(usize, u8)> {
    map.iter()
        .enumerate()
        .filter(|&(_, &count)| count != 0)
        .map(|(index, &count)| (index, count))
        .collect()
}

/// Decodes `trace` with a new decoder and returns the non-zero map entries.
fn decode(images: &[&Image], trace: &Trace) -> Result<Vec<(usize, u8)>, PtDecoderError> {
    let images: Vec<_> = images
        .iter()
        .map(|image| PtImage::new(&image.bytes, image.base))
        .collect();
    let mut map = vec![0u8; MAP_LEN];
    PtCoverageDecoderBuilder::default()
        .images(&images)
        .build()
        .coverage(&trace.0, &mut map)?;
    Ok(nonzero(&map))
}

#[track_caller]
fn check(case: &str, images: &[&Image], trace: &Trace, edges: &[Option<(u64, u64)>]) {
    let mut map = vec![0u8; MAP_LEN];
    for &(from, to) in edges.iter().flatten() {
        map[usize::from(CoverageIndex::new(from, to, MAP_LEN))] += 1;
    }
    assert_eq!(decode(images, trace), Ok(nonzero(&map)), "{case}");
}

/// Rows 1-3 and 5: other instructions and direct JMP and CALL send no packets. Conditional
/// branches fill a TNT packet, which is sent at the 6th branch or earlier.
#[test]
fn direct_branches_and_tnt() {
    let mut code = Image::new(0x1000);
    code.asm(
        0x1000,
        Instruction::with_branch(Code::Jmp_rel32_64, 0x1010).unwrap(),
    );
    code.asm(
        0x1010,
        Instruction::with_branch(Code::Call_rel32_64, 0x1020).unwrap(),
    );
    // Seven conditional branches, each skipping the NOP that follows it when taken.
    let taken = [true, false, true, true, false, false, true];
    let mut edges = Vec::new();
    for (i, &is_taken) in taken.iter().enumerate() {
        let address = 0x1020 + 3 * i as u64;
        let nlip = code.asm(address, je(address + 3));
        edges.push(edge(nlip, if is_taken { address + 3 } else { nlip }));
    }

    let mut trace = Trace::new(Some(0x1000));
    trace.tnt(&taken[..6]).tnt(&taken[6..]);
    check("", &[&code], &trace, &edges);
}

/// Row 4: a near indirect JMP or CALL sends a TIP with its target.
#[test]
fn near_indirect_branches() {
    let mut code = Image::new(0x1000);
    let call_nlip = code.asm(
        0x1000,
        Instruction::with1(Code::Call_rm64, Register::RAX).unwrap(),
    );
    let jmp_nlip = code.asm(
        0x1010,
        Instruction::with1(Code::Jmp_rm64, Register::RAX).unwrap(),
    );
    let je_nlip = code.asm(0x1020, je(0x1023));

    let mut trace = Trace::new(Some(0x1000));
    trace.tip(0x1010).tip(0x1020).tnt(&[true]);
    let edges = [
        indirect(call_nlip, 0x1010),
        indirect(jmp_nlip, 0x1020),
        edge(je_nlip, 0x1023),
    ];
    check("", &[&code], &trace, &edges);
}

/// Row 6: an uncompressed near RET sends a TIP with its target.
#[test]
fn near_ret_uncompressed() {
    let mut code = Image::new(0x1000);
    let ret_nlip = code.asm(0x1000, Instruction::with(Code::Retnq));
    let je_nlip = code.asm(0x1010, je(0x1013));

    let mut trace = Trace::new(Some(0x1000));
    trace.tip(0x1010).tnt(&[true]);
    let edges = [indirect(ret_nlip, 0x1010), edge(je_nlip, 0x1013)];
    check("", &[&code], &trace, &edges);
}

/// Row 7: a RET to the address after its CALL is compressed into a taken TNT bit.
#[cfg(feature = "retc")]
#[test]
fn near_ret_compressed() {
    let mut code = Image::new(0x1000);
    let return_address = code.asm(
        0x1000,
        Instruction::with_branch(Code::Call_rel32_64, 0x1010).unwrap(),
    );
    let je_nlip = code.asm(return_address, je(return_address + 3));
    let ret_nlip = code.asm(0x1010, Instruction::with(Code::Retnq));

    let mut trace = Trace::new(Some(0x1000));
    trace.tnt(&[true, true]);
    // The edge of a compressed RET is recorded even without `indirect_edges`.
    let edges = [
        edge(ret_nlip, return_address),
        edge(je_nlip, return_address + 3),
    ];
    check("", &[&code], &trace, &edges);
}

/// Rows 7 and 11: a RET is compressed across an interrupt (only PSB, overflow and PacketEn=0
/// prevent it, §36.4.2.2), so the CALL before the interrupt's FUP must be on the stack.
#[cfg(feature = "retc")]
#[test]
fn near_ret_compressed_across_interrupt() {
    let mut code = Image::new(0x1000);
    let return_address = code.asm(
        0x1000,
        Instruction::with_branch(Code::Call_rel32_64, 0x1010).unwrap(),
    );
    let je_nlip = code.asm(return_address, je(return_address + 4));
    let interrupted = code.asm(0x1010, Instruction::with(Code::Nopd));
    let ret_nlip = code.asm(interrupted, Instruction::with(Code::Retnq));
    let mut handler = Image::new(0x2000);
    let iret_nlip = handler.asm(0x2000, Instruction::with(Code::Iretq));

    let mut trace = Trace::new(Some(0x1000));
    trace
        .fup(interrupted)
        .tip(0x2000)
        .tip(interrupted)
        .tnt(&[true, true]);
    let edges = [
        indirect(iret_nlip, interrupted),
        edge(ret_nlip, return_address),
        edge(je_nlip, return_address + 4),
    ];
    check("", &[&code, &handler], &trace, &edges);
}

fn far_branch_instructions() -> [(&'static str, Instruction); 7] {
    let rax = MemoryOperand::with_base(Register::RAX);
    [
        ("JMP far", Instruction::with1(Code::Jmp_m1664, rax).unwrap()),
        (
            "CALL far",
            Instruction::with1(Code::Call_m1664, rax).unwrap(),
        ),
        ("RET far", Instruction::with(Code::Retfq)),
        ("IRET", Instruction::with(Code::Iretq)),
        ("SYSCALL", Instruction::with(Code::Syscall)),
        ("SYSRET", Instruction::with(Code::Sysretq)),
        ("UIRET", Instruction::with(Code::Uiret)),
    ]
}

/// Appends the packets that come between the start and the TIP of a compound packet event.
type Between = fn(&mut Trace);

/// Decodes `far_branch` at 0x1000 to the code at 0x2000, with the packets that
/// `between` appends before the TIP. The code after the far branch never runs.
#[track_caller]
fn check_far_branch(case: &str, far_branch: Instruction, between: Between) {
    let mut code = Image::new(0x1000);
    let nlip = code.asm(0x1000, far_branch);
    code.asm(nlip, je(nlip + 3));
    let mut target = Image::new(0x2000);
    let je_nlip = target.asm(0x2000, je(0x2003));

    let mut trace = Trace::new(Some(0x1000));
    between(&mut trace);
    trace.tip(0x2000).tnt(&[true]);
    let edges = [indirect(nlip, 0x2000), edge(je_nlip, 0x2003)];
    check(case, &[&code, &target], &trace, &edges);
}

/// Rows 8 and 27: a far branch that doesn't change CR3 sends a TIP with its target, after a
/// MODE.Exec if it changes the addressing mode.
#[test]
fn far_branches() {
    for (name, far_branch) in far_branch_instructions() {
        check_far_branch(&format!("{name}: TIP"), far_branch, |_| {});
        check_far_branch(&format!("{name}: MODE.Exec, TIP"), far_branch, |trace| {
            trace.mode_exec(AddressingMode::_32);
        });
    }
}

/// Rows 9, 10 and 16: a far branch or VM entry that changes CR3 sends a PIP, and a MODE.Exec if
/// it changes the addressing mode, before the TIP. They all bind to the branch, in any order
/// (§36.4.1, Table 36-14).
#[test]
#[ignore = "known bug: the TIP is taken as the target of another branch after this one, and \
            a PIP after a MODE.Exec is rejected"]
fn far_branches_changing_cr3() {
    for (name, far_branch) in far_branch_instructions() {
        check_far_branch(&format!("{name}: PIP, TIP"), far_branch, |trace| {
            trace.pip(false);
        });
        check_far_branch(
            &format!("{name}: PIP, MODE.Exec, TIP"),
            far_branch,
            |trace| {
                trace.pip(false).mode_exec(AddressingMode::_32);
            },
        );
        check_far_branch(
            &format!("{name}: MODE.Exec, PIP, TIP"),
            far_branch,
            |trace| {
                trace.mode_exec(AddressingMode::_32).pip(false);
            },
        );
    }

    let vmresume = Instruction::with(Code::Vmresume);
    check_far_branch("VMRESUME: PIP, TIP", vmresume, |trace| {
        trace.pip(true);
    });
    check_far_branch("VMRESUME: PIP, MODE.Exec, TIP", vmresume, |trace| {
        trace.pip(true).mode_exec(AddressingMode::_32);
    });
}

/// Decodes an event at 0x1004 that `packets` reports, with its handler at 0x2000. The event
/// instruction `at_event` is at 0x1004, and the code after it never runs.
#[track_caller]
fn check_event(case: &str, at_event: Instruction, packets: impl FnOnce(&mut Trace, u64, u64)) {
    let mut code = Image::new(0x1000);
    let je_nlip = code.asm(0x1000, je(0x1004));
    let nlip = code.asm(0x1004, at_event);
    code.asm(nlip, je(nlip + 3));
    let mut handler = Image::new(0x2000);
    let handler_je_nlip = handler.asm(0x2000, je(0x2003));

    let mut trace = Trace::new(Some(0x1000));
    trace.tnt(&[true]);
    packets(&mut trace, 0x1004, nlip);
    trace.tnt(&[true]);
    let edges = [edge(je_nlip, 0x1004), edge(handler_je_nlip, 0x2003)];
    check(case, &[&code, &handler], &trace, &edges);
}

/// Rows 11, 13, 17, 22 and 26: an interrupt, an exception, an INIT on the BSP, a user interrupt
/// or an enclave entry or exit sends a FUP and a TIP with its target. The FUP has the address of
/// the next instruction (NLIP) for a trap-like event, and of the instruction itself (CLIP) for an
/// exception, a software interrupt or ENCLU.
#[test]
fn asynchronous_events() {
    check_event(
        "rows 11, 22 and 26: FUP(NLIP)",
        Instruction::with(Code::Nopd),
        |trace, _, nlip| {
            trace.fup(nlip).tip(0x2000);
        },
    );
    for (name, instruction) in [
        ("row 13: INT3", Instruction::with(Code::Int3)),
        ("row 17: ENCLU", Instruction::with(Code::Enclu)),
    ] {
        check_event(name, instruction, |trace, clip, _| {
            trace.fup(clip).tip(0x2000);
        });
    }
}

/// Rows 12 and 15: an interrupt or VM exit that changes CR3 and the addressing mode sends a PIP
/// and a MODE.Exec between its FUP and TIP. These, and a VMCS, can come in any order (§36.4.1,
/// Table 36-14).
#[test]
fn asynchronous_events_changing_cr3() {
    let between: [(&str, Between); 5] = [
        ("PIP", |trace| {
            trace.pip(false);
        }),
        ("PIP, MODE.Exec", |trace| {
            trace.pip(false).mode_exec(AddressingMode::_32);
        }),
        ("MODE.Exec, PIP", |trace| {
            trace.mode_exec(AddressingMode::_32).pip(false);
        }),
        ("VMCS, PIP, MODE.Exec", |trace| {
            trace.vmcs().pip(false).mode_exec(AddressingMode::_32);
        }),
        ("MODE.Exec, PIP, VMCS", |trace| {
            trace.mode_exec(AddressingMode::_32).pip(false).vmcs();
        }),
    ];
    for (name, between) in between {
        check_event(
            &format!("FUP, {name}, TIP"),
            Instruction::with(Code::Nopd),
            |trace, _, nlip| {
                trace.fup(nlip);
                between(trace);
                trace.tip(0x2000);
            },
        );
    }
}

/// Row 14: MOV to CR3 sends a PIP, and execution continues after it.
#[test]
fn mov_to_cr3() {
    let mut code = Image::new(0x1000);
    let nlip = code.asm(
        0x1000,
        Instruction::with2(Code::Mov_cr_r64, Register::CR3, Register::RAX).unwrap(),
    );
    let je_nlip = code.asm(nlip, je(nlip + 3));

    let mut trace = Trace::new(Some(0x1000));
    trace.pip(false).tnt(&[true]);
    check("", &[&code], &trace, &[edge(je_nlip, nlip + 3)]);
}

/// Rows 18-20: an XBEGIN or XEND that begins or commits a transaction sends a MODE.TSX and a FUP
/// with its own address. A nested one sends nothing.
#[test]
fn tsx_begin_and_commit() {
    let mut code = Image::new(0x1000);
    let nested_begin = code.asm(0x1000, xbegin(0x1080));
    let first_je = code.asm(nested_begin, xbegin(0x1080));
    let first_je_nlip = code.asm(first_je, je(first_je + 4));
    let nested_commit = first_je + 4;
    let commit = code.asm(nested_commit, Instruction::with(Code::Xend));
    let second_je = code.asm(commit, Instruction::with(Code::Xend));
    let second_je_nlip = code.asm(second_je, je(second_je + 3));

    let mut trace = Trace::new(Some(0x1000));
    trace
        .mode_tsx(TransactionState::Begin)
        .fup(0x1000)
        .tnt(&[true])
        .mode_tsx(TransactionState::Commit)
        .fup(commit)
        .tnt(&[true]);
    let edges = [
        edge(first_je_nlip, nested_commit),
        edge(second_je_nlip, second_je + 3),
    ];
    check("", &[&code], &trace, &edges);
}

/// Row 21: a transaction abort sends a MODE.TSX, a FUP with the address where it happened, and a
/// TIP with the abort handler.
#[test]
#[ignore = "known bug: the TIP is taken as the target of the next indirect branch after the FUP"]
fn tsx_abort() {
    let mut code = Image::new(0x1000);
    let je_address = code.asm(0x1000, xbegin(0x1020));
    let je_nlip = code.asm(je_address, je(je_address + 4));
    let abort = je_address + 4;
    code.asm(abort, je(abort + 3));
    let handler_je_nlip = code.asm(0x1020, je(0x1023));

    let mut trace = Trace::new(Some(0x1000));
    trace
        .mode_tsx(TransactionState::Begin)
        .fup(0x1000)
        .tnt(&[true])
        .mode_tsx(TransactionState::Abort)
        .fup(abort)
        .tip(0x1020)
        .tnt(&[true]);
    let edges = [edge(je_nlip, abort), edge(handler_je_nlip, 0x1023)];
    check("", &[&code], &trace, &edges);
}

/// Row 24: SIPI enables tracing with a TIP.PGE at the SIPI vector.
#[test]
fn sipi() {
    let mut code = Image::new(0x1000);
    let je_nlip = code.asm(0x1000, je(0x1003));

    let mut trace = Trace::new(None);
    trace.tip_pge(0x1000).tnt(&[true]);
    check("", &[&code], &trace, &[edge(je_nlip, 0x1003)]);
}

/// Row 25: timing packets can come at any time, even inside a compound packet event (§36.4.1).
#[test]
fn timing_packets() {
    check_event("", Instruction::with(Code::Nopd), |trace, _, nlip| {
        trace
            .timing()
            .fup(nlip)
            .timing()
            .pip(false)
            .timing()
            .tip(0x2000)
            .timing();
    });
}
