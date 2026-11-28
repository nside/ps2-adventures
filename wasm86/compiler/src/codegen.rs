//! Direct `wasm32v1-none` -> pure Intel 8086 real-mode NASM translator.
//!
//! Stack & ABI invariants:
//! - `CS == DS` throughout normal execution (`SS == CS` in `.COM`, separate
//!   stack segment in `.EXE`; `ES` holds linear memory `[__mem_seg]`).
//! - WASM operand stack lives directly on the 8086 hardware stack (`SS:SP`,
//!   growing down):
//!   * `i32` occupies 2 words (4 bytes): `[sp+0] = lo16`, `[sp+2] = hi16`.
//!     `PUSH_I32`: `push dx` (hi), `push ax` (lo).
//!     `POP_I32`:  `pop ax`  (lo), `pop dx`  (hi).
//!   * `i64` occupies 4 words (8 bytes): `[sp+0] = w0 (lowest)` .. `[sp+6] = w3`.
//! - Function ABI (`func_N`):
//!   * Caller pushes arguments left-to-right (`arg 0` first, `arg K-1` last).
//!   * `call near func_N` pushes 2-byte return `IP`.
//!   * Prologue: `push bp; mov bp, sp; sub sp, <local_bytes>` (zero-initialized).
//!     Thus arguments reside at positive `[bp + 4 + offset]` and non-param
//!     locals reside at negative `[bp - offset]`.
//!   * Return values:
//!     - `i32`: returned in `DX:AX` (`AX` = low, `DX` = high).
//!     - `i64`: returned in `[__tmp64_a + 0..8]`.
//!   * Caller pops the argument words (`add sp, <param_bytes>`) and pushes
//!     the return value onto the operand stack.
//!   * `SI`/`DI` are callee-saved. A function keeps its most used `i32` local
//!     in `DI:SI` and saves the caller's values just below its locals.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::runtime::{
    adapt_import_for_far_call, elks_multiseg_entry, emit_import, COM_PREAMBLE, DOS_RUNTIME_HEAD,
    ELKS_DATA_PREAMBLE, ELKS_MULTISEG_INIT, ELKS_PREAMBLE, EXE_MULTISEG_INIT, EXE_PREAMBLE, RUNTIME_MATH,
};
use crate::wasm::*;
use crate::OutputFormat;

/// Dedicated 8086 hardware stack size (`SS:SP`): placed right after `__image_end`
/// in `.COM` BSS, or in its own uninitialized stack segment after init data in
/// `.EXE`, and included in the `INT 21h AH=4Ah` MCB shrink so `[__mem_seg]`
/// allocated immediately above never overlaps `SS:SP`.
const HW_STACK_BYTES: usize = 8192;

/// Starts the comment line before each compiled function.
pub(crate) const FUNC_MARKER: &str = "; ---- func #";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CtrlKind {
    Block,
    Loop,
    If { else_lbl: u32, has_else: bool },
}

#[derive(Clone, Debug)]
struct CtrlFrame {
    kind: CtrlKind,
    start_lbl: u32,
    end_lbl: u32,
    result: Option<ValType>,
    /// Operand type stack length upon entering this block (before any result).
    base_len: usize,
    /// Operand stack word depth upon entering this block (before any result).
    base_words: usize,
    /// True once an unconditional control transfer (`br`, `return`, `unreachable`)
    /// has occurred at the top of this frame; subsequent instructions until `else`
    /// or `end` are unreachable polymorphic WASM dead code.
    unreachable: bool,
}

impl CtrlFrame {
    /// Stack word count carried across a branch targeting this frame!
    /// For `Loop`, branches jump to the loop header (0 values in MVP/v1).
    /// For `Block` / `If` (and function body), branches jump to `end` carrying `result`.
    fn branch_arity_words(&self) -> usize {
        match self.kind {
            CtrlKind::Loop => 0,
            CtrlKind::Block | CtrlKind::If { .. } => self.result.map_or(0, ValType::words),
        }
    }

    fn branch_label(&self) -> u32 {
        match self.kind {
            CtrlKind::Loop => self.start_lbl,
            CtrlKind::Block | CtrlKind::If { .. } => self.end_lbl,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct LocalSlot {
    ty: ValType,
    /// Signed byte offset from `BP` to the lowest 16-bit word (`w0`) of this local.
    /// Words `w0, w1, ...` sit at `[bp + bp_off]`, `[bp + bp_off + 2]`, ...
    bp_off: i32,
}

#[derive(Clone, Copy, Debug)]
enum Cmp32Kind {
    Eq,
    Ne,
    LtS,
    LtU,
    GtS,
    GtU,
    LeS,
    LeU,
    GeS,
    GeU,
}

/// A comparison whose operands are already popped into registers
/// (`a` in DX:AX, `b` in CX:BX) and that a following `br_if`/`if` consumes.
#[derive(Clone, Copy, Debug)]
enum Cond {
    Cmp(Cmp32Kind),
    Eqz,
    Nez,
}

impl Cond {
    fn inverse(self) -> Cond {
        use Cmp32Kind::*;
        match self {
            Cond::Eqz => Cond::Nez,
            Cond::Nez => Cond::Eqz,
            Cond::Cmp(k) => Cond::Cmp(match k {
                Eq => Ne,
                Ne => Eq,
                LtS => GeS,
                GeS => LtS,
                GtS => LeS,
                LeS => GtS,
                LtU => GeU,
                GeU => LtU,
                GtU => LeU,
                LeU => GtU,
            }),
        }
    }
}

/// Jumps (short) to `.L{false_l}` when `cond` is false; falls through when true.
fn emit_cond_false_jump(asm: &mut String, cond: Cond, false_l: u32, lbl: &mut u32) {
    use Cmp32Kind::*;
    let k = match cond {
        Cond::Eqz => {
            writeln!(asm, "    or   ax, dx\n    jnz  .L{false_l}").unwrap();
            return;
        }
        Cond::Nez => {
            writeln!(asm, "    or   ax, dx\n    jz   .L{false_l}").unwrap();
            return;
        }
        Cond::Cmp(k) => k,
    };
    match k {
        Eq => {
            writeln!(asm, "    cmp  ax, bx\n    jne  .L{false_l}\n    cmp  dx, cx\n    jne  .L{false_l}")
                .unwrap();
        }
        Ne => {
            let t = fresh_lbl(lbl);
            writeln!(asm, "    cmp  ax, bx\n    jne  .L{t}\n    cmp  dx, cx\n    je   .L{false_l}\n.L{t}:")
                .unwrap();
        }
        _ => {
            let (hi_true, hi_false, lo_false) = match k {
                LtS => ("jl", "jg", "jae"),
                GtS => ("jg", "jl", "jbe"),
                LeS => ("jl", "jg", "ja"),
                GeS => ("jg", "jl", "jb"),
                LtU => ("jb", "ja", "jae"),
                GtU => ("ja", "jb", "jbe"),
                LeU => ("jb", "ja", "ja"),
                GeU => ("ja", "jb", "jb"),
                Eq | Ne => unreachable!(),
            };
            let t = fresh_lbl(lbl);
            writeln!(
                asm,
                "    cmp  dx, cx\n    {hi_true:<4} .L{t}\n    {hi_false:<4} .L{false_l}\n    cmp  ax, bx\n    {lo_false:<4} .L{false_l}\n.L{t}:"
            )
            .unwrap();
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Cmp64Kind {
    Eq,
    Ne,
    LtS,
    LtU,
    GtS,
    GtU,
    LeS,
    LeU,
    GeS,
    GeU,
}

pub fn translate(
    m: &Module,
    peephole: bool,
    format: OutputFormat,
    mem_bounds: bool,
) -> Result<String, String> {
    if m.mem_min_pages > 1 {
        return Err(format!(
            "module requests {} WASM memory pages ({} KB), but 8086 linear segment holds at most 1 page (64 KB). \
             Reduce static buffers or stack size.",
            m.mem_min_pages,
            m.mem_min_pages * 64
        ));
    }

    // Locate `_start` export (or WASM start function).
    let entry_idx = m
        .exports
        .iter()
        .find_map(|e| match (&e.kind, e.name.as_str()) {
            (ExportKind::Func(idx), "_start" | "main") => Some(*idx),
            _ => None,
        })
        .or(m.start_func)
        .ok_or_else(|| "module must export `pub extern \"C\" fn _start()`".to_string())?;

    let entry_ty = m.func_type(entry_idx)?;
    if !entry_ty.params.is_empty() {
        return Err("`_start` must take zero arguments".into());
    }

    // Every import must be a host function the runtime implements.
    let mut used_imports = BTreeSet::new();
    for (i, imp) in m.imports.iter().enumerate() {
        if imp.module != crate::IMPORT_MODULE {
            return Err(format!(
                "unsupported import `{}::{}` (import #{i}); only `#[link(wasm_import_module = \"{}\")]` is supported",
                imp.module, imp.name, crate::IMPORT_MODULE
            ));
        }
        if emit_import(&imp.name, format).is_none() {
            return Err(format!("unknown `{}` host function `{}`", crate::IMPORT_MODULE, imp.name));
        }
        used_imports.insert(imp.name.clone());
    }

    // Validate active data segments before emitting `__init_data` and data blobs.
    let mut total_data_bytes: usize = 0;
    for (di, seg) in m.data.iter().enumerate() {
        if seg.bytes.is_empty() {
            continue;
        }
        let end = seg.offset as usize + seg.bytes.len();
        if end > 65_536 {
            return Err(format!(
                "data segment #{di} (offset {}, len {}) exceeds 64 KB linear memory",
                seg.offset,
                seg.bytes.len()
            ));
        }
        total_data_bytes += seg.bytes.len();
    }
    if format == OutputFormat::Exe && total_data_bytes > 65_536 {
        return Err(format!(
            "total active data ({total_data_bytes} bytes) exceeds 64 KB .EXE init data segment"
        ));
    }
    if format == OutputFormat::Elks && total_data_bytes > 48 * 1024 {
        return Err(format!(
            "total active data ({total_data_bytes} bytes) exceeds 48 KB ELKS init data budget"
        ));
    }

    // Emit all defined WASM functions first (near calls) so ELKS can check if
    // the module fits in a single 64 KB code segment or needs multi-segment far code.
    let mut lbl_counter: u32 = 1;
    let mut func_bodies: Vec<String> = Vec::with_capacity(m.funcs.len());
    let mut total_est_code: usize = 5500;
    for (def_idx, body) in m.funcs.iter().enumerate() {
        let func_idx = (m.imports.len() + def_idx) as u32;
        let mut body_asm = String::new();
        emit_function(&mut body_asm, m, func_idx, body, &mut lbl_counter, false, mem_bounds)?;
        let final_body = if peephole { crate::peephole::optimize(&body_asm) } else { body_asm };
        total_est_code += estimate_asm_bytes(&final_body);
        func_bodies.push(final_body);
    }

    if format == OutputFormat::Elks && total_est_code > 56_000 {
        return emit_elks_multiseg(m, entry_idx, &used_imports, peephole, mem_bounds);
    }
    if format == OutputFormat::Exe && total_est_code > 62_000 {
        return emit_exe_multiseg(m, entry_idx, &used_imports, peephole, mem_bounds);
    }

    let mut asm = String::with_capacity(64 * 1024);
    match format {
        OutputFormat::Com => {
            asm.push_str(COM_PREAMBLE);
            asm.push_str(DOS_RUNTIME_HEAD);
        }
        OutputFormat::Exe => {
            asm.push_str(EXE_PREAMBLE);
            asm.push_str(DOS_RUNTIME_HEAD);
        }
        OutputFormat::Elks => {
            asm.push_str(ELKS_PREAMBLE);
        }
    }
    asm.push_str(RUNTIME_MATH);
    asm.push('\n');

    // Entry wrapper (`__entry_start`)
    writeln!(asm, "__entry_start:").unwrap();
    if let Some(s) = m.start_func {
        if s != entry_idx {
            writeln!(asm, "    call {}", func_symbol(m, s)).unwrap();
        }
    }
    writeln!(asm, "    call {}", func_symbol(m, entry_idx)).unwrap();
    writeln!(asm, "    ret\n").unwrap();

    // Emit the referenced host functions
    for name in &used_imports {
        asm.push_str(emit_import(name, format).unwrap().as_ref());
        asm.push('\n');
    }

    // Build indirect call table (`__table_funcs` and `__table_types`)
    let table_entries = build_table_entries(m);
    let table_len = table_entries.len();
    let mut tables_and_globals = String::new();
    writeln!(tables_and_globals, "align 2").unwrap();
    writeln!(tables_and_globals, "__table_len equ {table_len}").unwrap();
    writeln!(tables_and_globals, "__table_funcs:").unwrap();
    for entry in &table_entries {
        match entry {
            Some(fidx) => writeln!(tables_and_globals, "    dw {}", func_symbol(m, *fidx)).unwrap(),
            None => writeln!(tables_and_globals, "    dw __trap").unwrap(),
        }
    }
    emit_table_types_and_globals(&mut tables_and_globals, m, &table_entries)?;

    if format != OutputFormat::Elks {
        asm.push_str(&tables_and_globals);
    }

    for body in &func_bodies {
        asm.push_str(body);
    }

    // Emit active data segments initializer
    emit_init_data(&mut asm, m, total_data_bytes, format);

    match format {
        OutputFormat::Com => {
            for (di, seg) in m.data.iter().enumerate() {
                if seg.bytes.is_empty() {
                    continue;
                }
                writeln!(asm, "__data_{di}:").unwrap();
                for chunk in seg.bytes.chunks(16) {
                    let hex: Vec<String> = chunk.iter().map(|b| format!("0x{b:02X}")).collect();
                    writeln!(asm, "    db {}", hex.join(", ")).unwrap();
                }
            }
            writeln!(asm, "\nalign 2").unwrap();
            writeln!(asm, "__image_end:").unwrap();
            writeln!(asm, "__stack_bot equ __image_end").unwrap();
            writeln!(asm, "__stack_size equ {HW_STACK_BYTES}").unwrap();
        }
        OutputFormat::Exe => {
            writeln!(asm, "align 16, db 0").unwrap();
            writeln!(asm, "__code_end:\n").unwrap();
            writeln!(asm, "section .data follows=.text align=16 vstart=0").unwrap();
            writeln!(asm, "__data_base:").unwrap();
            for (di, seg) in m.data.iter().enumerate() {
                if seg.bytes.is_empty() {
                    continue;
                }
                writeln!(asm, "__data_{di}:").unwrap();
                for chunk in seg.bytes.chunks(16) {
                    let hex: Vec<String> = chunk.iter().map(|b| format!("0x{b:02X}")).collect();
                    writeln!(asm, "    db {}", hex.join(", ")).unwrap();
                }
            }
            writeln!(asm, "align 16, db 0").unwrap();
            writeln!(asm, "__data_end:\n").unwrap();
            writeln!(asm, "__code_size  equ (__code_end - __image_start)").unwrap();
            writeln!(asm, "__data_size  equ (__data_end - __data_base)").unwrap();
            writeln!(asm, "__exe_size   equ 32 + __code_size + __data_size").unwrap();
            writeln!(asm, "__data_para  equ __code_size >> 4").unwrap();
            writeln!(asm, "__stack_para equ (__code_size + __data_size) >> 4").unwrap();
            writeln!(asm, "__stack_size equ {HW_STACK_BYTES}").unwrap();
        }
        OutputFormat::Elks => {
            writeln!(asm, "align 2, db 0").unwrap();
            writeln!(asm, "__code_end:\n").unwrap();
            writeln!(asm, "section .data follows=.text align=1 vstart=0").unwrap();
            asm.push_str(ELKS_DATA_PREAMBLE);
            asm.push('\n');
            asm.push_str(&tables_and_globals);
            for (di, seg) in m.data.iter().enumerate() {
                if seg.bytes.is_empty() {
                    continue;
                }
                writeln!(asm, "__data_{di}:").unwrap();
                for chunk in seg.bytes.chunks(16) {
                    let hex: Vec<String> = chunk.iter().map(|b| format!("0x{b:02X}")).collect();
                    writeln!(asm, "    db {}", hex.join(", ")).unwrap();
                }
            }
            writeln!(asm, "align 2, db 0").unwrap();
            writeln!(asm, "__data_end:").unwrap();
            writeln!(asm, "__elks_buf   equ (__data_end - __data_base)").unwrap();
            writeln!(asm, "__code_size  equ (__code_end - __image_start)").unwrap();
            writeln!(asm, "__data_size  equ (__data_end - __data_base)").unwrap();
            writeln!(asm, "__stack_size equ {HW_STACK_BYTES}").unwrap();
        }
    }

    Ok(asm)
}

fn func_symbol(m: &Module, func_idx: u32) -> String {
    let idx = func_idx as usize;
    if idx < m.imports.len() {
        format!("__imp_{}", m.imports[idx].name)
    } else {
        format!("__func_{func_idx}")
    }
}

fn fptr_symbol(m: &Module, func_idx: u32) -> String {
    let idx = func_idx as usize;
    if idx < m.imports.len() {
        format!("__fptr_imp_{}", m.imports[idx].name)
    } else {
        format!("__fptr_func_{func_idx}")
    }
}

fn build_table_entries(m: &Module) -> Vec<Option<u32>> {
    let mut table_len = m.table_min as usize;
    for seg in &m.elements {
        table_len = table_len.max(seg.offset as usize + seg.func_indices.len());
    }
    let mut table_entries: Vec<Option<u32>> = vec![None; table_len];
    for seg in &m.elements {
        for (i, &fidx) in seg.func_indices.iter().enumerate() {
            table_entries[seg.offset as usize + i] = Some(fidx);
        }
    }
    table_entries
}

fn emit_table_types_and_globals(
    out: &mut String,
    m: &Module,
    table_entries: &[Option<u32>],
) -> Result<(), String> {
    writeln!(out, "__table_types:").unwrap();
    for entry in table_entries {
        match entry {
            Some(fidx) => {
                let ty = m.func_type(*fidx)?;
                let canon = m.types.iter().position(|t| t == ty).unwrap_or(0);
                writeln!(out, "    dw {canon}").unwrap();
            }
            None => writeln!(out, "    dw 0xFFFF").unwrap(),
        }
    }
    out.push('\n');

    writeln!(out, "align 2").unwrap();
    for (gi, g) in m.globals.iter().enumerate() {
        match g.init {
            ConstVal::I32(v) => {
                let u = v as u32;
                writeln!(out, "__global_{gi}: dw 0x{:04X}, 0x{:04X}", u & 0xFFFF, u >> 16).unwrap();
            }
            ConstVal::I64(v) => {
                let u = v as u64;
                writeln!(
                    out,
                    "__global_{gi}: dw 0x{:04X}, 0x{:04X}, 0x{:04X}, 0x{:04X}",
                    u & 0xFFFF,
                    (u >> 16) & 0xFFFF,
                    (u >> 32) & 0xFFFF,
                    (u >> 48) & 0xFFFF
                )
                .unwrap();
            }
        }
    }
    out.push('\n');
    Ok(())
}

fn emit_init_data(asm: &mut String, m: &Module, total_data_bytes: usize, format: OutputFormat) {
    writeln!(asm, "__init_data:").unwrap();
    if total_data_bytes > 0 {
        if format == OutputFormat::Elks {
            writeln!(asm, "    mov  es, [__mem_seg]").unwrap();
        } else {
            writeln!(asm, "    mov  es, [cs:__mem_seg]").unwrap();
        }
        if format == OutputFormat::Exe {
            writeln!(asm, "    mov  ax, cs").unwrap();
            writeln!(asm, "    add  ax, __data_para").unwrap();
            writeln!(asm, "    mov  ds, ax").unwrap();
        }
        for (di, seg) in m.data.iter().enumerate() {
            if seg.bytes.is_empty() {
                continue;
            }
            if format == OutputFormat::Exe {
                writeln!(asm, "    mov  si, __data_{di} - __data_base").unwrap();
            } else {
                writeln!(asm, "    mov  si, __data_{di}").unwrap();
            }
            writeln!(asm, "    mov  di, 0x{:04X}", seg.offset).unwrap();
            let words = seg.bytes.len() / 2;
            if words > 0 {
                writeln!(asm, "    mov  cx, {words}").unwrap();
                writeln!(asm, "    rep  movsw").unwrap();
            }
            if seg.bytes.len() % 2 != 0 {
                writeln!(asm, "    movsb").unwrap();
            }
        }
        if format == OutputFormat::Exe {
            writeln!(asm, "    push cs").unwrap();
            writeln!(asm, "    pop  ds").unwrap();
        }
    }
    writeln!(asm, "    ret\n").unwrap();
}

/// Per-instruction upper-bound byte estimate for 8086 NASM emitted by `codegen`.
/// Distinguishes 1-byte register ops, 2-byte reg-reg/short-jcc ops, 3-4 byte memory ops,
/// and 6-byte mem+imm16 ops so neither i32-heavy nor i64-heavy segments overflow 64 KB.
fn estimate_asm_bytes(body: &str) -> usize {
    let mut bytes = 16usize;
    for line in body.lines() {
        let code = line.split(';').next().unwrap_or("").trim();
        if code.is_empty() || code.ends_with(':') || code.starts_with("align") {
            continue;
        }
        let (op, rest) = code.split_once(char::is_whitespace).unwrap_or((code, ""));
        let rest = rest.trim();
        bytes += match op {
            "dw" => 2,
            "db" => rest.split(',').count(),
            "ret" | "retf" | "cld" | "std" | "cwd" | "cbw" | "nop" | "movsb" | "movsw" | "stosb"
            | "stosw" | "lodsb" | "lodsw" | "xchg" => 1,
            "push" | "pop" | "inc" | "dec" => {
                if rest.contains('[') {
                    4
                } else {
                    1
                }
            }
            "call" | "jmp" => {
                if rest.contains('[') {
                    4
                } else if rest.starts_with("short") {
                    2
                } else {
                    3
                }
            }
            _ if op.starts_with('j') || op == "loop" => 2,
            _ => {
                let has_mem = rest.contains('[');
                let has_seg_override = rest.contains("es:") || rest.contains("cs:") || rest.contains("ds:");
                let seg_extra = usize::from(has_seg_override);
                if !has_mem {
                    if let Some((_, rhs)) = rest.split_once(',') {
                        let rhs = rhs.trim();
                        if rhs.starts_with("0x")
                            || rhs.starts_with('-')
                            || rhs.as_bytes().first().is_some_and(u8::is_ascii_digit)
                        {
                            3
                        } else {
                            2
                        }
                    } else {
                        2
                    }
                } else {
                    let has_imm = rest.split_once(',').is_some_and(|(_, rhs)| {
                        let r = rhs.trim();
                        r.starts_with("0x")
                            || r.starts_with('-')
                            || r.as_bytes().first().is_some_and(u8::is_ascii_digit)
                    });
                    4 + seg_extra + if has_imm { 2 } else { 0 }
                }
            }
        };
    }
    bytes
}

/// Rewrites `__rt_*` calls and `__trap` jumps in a function placed in code segment `seg_idx > 0`.
fn rewrite_far_seg_body(body: &str, seg_idx: usize, used_far_rt: &mut BTreeSet<String>) -> String {
    let mut out = String::with_capacity(body.len() + 64);
    for line in body.lines() {
        let trimmed = line.split(';').next().unwrap_or("").trim();
        if let Some(rt_name) = trimmed.strip_prefix("call __rt_") {
            let name = rt_name.trim();
            used_far_rt.insert(name.to_string());
            writeln!(out, "    call far [__fptr_rt_{name}]").unwrap();
        } else if trimmed == "jmp  near __trap" || trimmed == "jmp near __trap" {
            writeln!(out, "    jmp  near __trap_s{seg_idx}").unwrap();
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Emits a multi-segment ELKS Linux-8086 executable using far calls via a `DS` pointer table:
/// - 2 code segments (<= 128 KB code): ELKS medium-model `a.out` (`hlen = 64`, `tseg` + `esh_ftseg`, zero relocs).
/// - 3..=4 code segments (<= 256 KB code): ELKS OS/2 `NE` (`MZ` + `NE`, `K` code segs + 1 auto data seg, `K` relocs).
fn emit_elks_multiseg(
    m: &Module,
    entry_idx: u32,
    used_imports: &BTreeSet<String>,
    peephole: bool,
    mem_bounds: bool,
) -> Result<String, String> {
    const MAX_ELKS_CODE_SEGS: usize = 4; // ELKS MAX_SEGS = 5 (4 code + 1 data)

    let mut lbl_counter: u32 = 1;
    let mut func_bodies: Vec<String> = Vec::with_capacity(m.funcs.len());
    let mut func_ests: Vec<usize> = Vec::with_capacity(m.funcs.len());
    for (def_idx, body) in m.funcs.iter().enumerate() {
        let func_idx = (m.imports.len() + def_idx) as u32;
        let mut body_asm = String::new();
        emit_function(&mut body_asm, m, func_idx, body, &mut lbl_counter, true, mem_bounds)?;
        let final_body = if peephole { crate::peephole::optimize(&body_asm) } else { body_asm };
        func_ests.push(estimate_asm_bytes(&final_body));
        func_bodies.push(final_body);
    }

    // Estimate segment 0 fixed preamble (startup + RUNTIME_MATH + used imports + far trampolines).
    let mut seg0_overhead: usize = estimate_asm_bytes(RUNTIME_MATH) + 1200;
    for name in used_imports {
        if let Some(raw) = emit_import(name, OutputFormat::Elks) {
            seg0_overhead += estimate_asm_bytes(raw.as_ref());
        }
    }

    // Balanced LPT bin-packing across 2..=4 code segments: sorts functions largest-first
    // and places each into the least-loaded segment so all segments stay balanced well under 64 KB.
    let pack = |seg_cap: usize, scale_pct: usize| -> Option<(usize, Vec<usize>)> {
        let mut order: Vec<usize> = (0..func_ests.len()).collect();
        order.sort_by(|&a, &b| func_ests[b].cmp(&func_ests[a]));
        for k in 2..=MAX_ELKS_CODE_SEGS {
            let mut used = vec![32usize; k];
            used[0] = seg0_overhead * scale_pct / 100;
            let mut seg_of = vec![0usize; func_ests.len()];
            let mut ok = true;
            for &i in &order {
                let est = func_ests[i] * scale_pct / 100;
                // Pick the segment with the largest remaining headroom (`seg_cap - used[s]`).
                let best = (0..k).filter(|&s| used[s] + est <= seg_cap).max_by_key(|&s| seg_cap - used[s]);
                if let Some(s) = best {
                    used[s] += est;
                    seg_of[i] = s;
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                return Some((k, seg_of));
            }
        }
        None
    };

    let total_est: usize = func_ests.iter().sum();
    let max_est: usize = func_ests.iter().copied().max().unwrap_or(0);
    let (num_segs, mut seg_of) = pack(62_000, 100)
        .or_else(|| pack(63_500, 90))
        .or_else(|| pack(64_200, 80))
        .or_else(|| pack(64_800, 72))
        .or_else(|| pack(65_000, 66))
        .ok_or_else(|| {
            format!(
                "ELKS program exceeds 4-segment (256 KB) multi-segment code limit (MAX_SEGS=5; est total={total_est} B across {} funcs, largest={max_est} B)",
                func_ests.len()
            )
        })?;

    // Ensure every segment 0..num_segs has at least one byte (required by OS/2 NE loader).
    if num_segs == 2 && !seg_of.contains(&1) && !seg_of.is_empty() {
        *seg_of.last_mut().unwrap() = 1;
    }

    // Rewrite functions in segments 1..num_segs and collect referenced `__rt_*` trampolines.
    let mut used_far_rt: BTreeSet<String> = BTreeSet::new();
    let mut seg_funcs: Vec<Vec<String>> = vec![Vec::new(); num_segs];
    for (def_idx, body) in func_bodies.into_iter().enumerate() {
        let s = seg_of[def_idx];
        if s == 0 {
            seg_funcs[0].push(body);
        } else {
            seg_funcs[s].push(rewrite_far_seg_body(&body, s, &mut used_far_rt));
        }
    }

    let is_ne = num_segs >= 3;
    let total_data_bytes: usize = m.data.iter().map(|s| s.bytes.len()).sum();
    let table_entries = build_table_entries(m);
    let table_len = table_entries.len();

    let mut asm = String::with_capacity(128 * 1024);
    writeln!(asm, "; ============================================================================").unwrap();
    if is_ne {
        writeln!(
            asm,
            "; Generated by wasm86: #![no_std] Rust -> ELKS Linux-8086 OS/2 NE ({num_segs} code segs)"
        )
        .unwrap();
    } else {
        writeln!(asm, "; Generated by wasm86: #![no_std] Rust -> ELKS Linux-8086 Medium a.out (2 code segs)")
            .unwrap();
    }
    writeln!(asm, "; ============================================================================").unwrap();
    writeln!(asm, "BITS 16").unwrap();
    writeln!(asm, "CPU 8086\n").unwrap();

    if !is_ne {
        // 64-byte ELKS medium-model Minix a.out header (EXEC_FARTEXT_HDR_SIZE = 32 + 32)
        writeln!(asm, "section hdr start=0 vstart=0").unwrap();
        writeln!(asm, "__hdr_start:").unwrap();
        writeln!(asm, "    dd 0x04300301                       ; MINIX_SPLITID_AHISTORICAL").unwrap();
        writeln!(asm, "    db 64                               ; hlen = EXEC_FARTEXT_HDR_SIZE").unwrap();
        writeln!(asm, "    db 0                                ; reserved1").unwrap();
        writeln!(asm, "    dw 1                                ; version 1").unwrap();
        writeln!(asm, "    dd __text0_size                     ; tseg (near text bytes, mult of 16)")
            .unwrap();
        writeln!(asm, "    dd __data_size                      ; dseg").unwrap();
        writeln!(asm, "    dd 512                              ; bseg (__elks_buf)").unwrap();
        writeln!(asm, "    dd 0                                ; entry (CS:0000)").unwrap();
        writeln!(asm, "    dw 0x0100                           ; chmem").unwrap();
        writeln!(asm, "    dw __stack_size                     ; minstack").unwrap();
        writeln!(asm, "    dd 0                                ; syms").unwrap();
        writeln!(asm, "    dd 0, 0, 0, 0                       ; msh_trsize, msh_drsize, tbase, dbase")
            .unwrap();
        writeln!(asm, "    dd __text1_size                     ; esh_ftseg (far text bytes)").unwrap();
        writeln!(asm, "    dd 0                                ; esh_ftrsize").unwrap();
        writeln!(asm, "    dw 0, 0, 0, 0                       ; esh_compr_*, reserved\n").unwrap();
        writeln!(asm, "section text0 follows=hdr align=1 vstart=0").unwrap();
    } else {
        // ELKS OS/2 v1.x NE multi-segment executable (MZ 64B + NE 64B + segment table)
        let auto_data_seg = num_segs + 1;
        writeln!(asm, "section hdr start=0 vstart=0").unwrap();
        writeln!(asm, "__hdr_start:").unwrap();
        writeln!(asm, "    db \"MZ\"").unwrap();
        writeln!(asm, "    times 0x3C - ($ - $$) db 0").unwrap();
        writeln!(asm, "    dd 0x00000040                       ; ext_hdr_offset = 64").unwrap();
        // OS/2 NE header at 0x40 (64 bytes)
        writeln!(asm, "    db \"NE\"                             ; +0x00 magic").unwrap();
        writeln!(asm, "    db 0, 0                             ; +0x02 linker ver/rev").unwrap();
        writeln!(asm, "    dw 0, 0                             ; +0x04 entry table").unwrap();
        writeln!(asm, "    dd 0                                ; +0x08 crc32").unwrap();
        writeln!(asm, "    db 0x02, 0x00                       ; +0x0C NEPRG_FLG_MULTIPLEDATA").unwrap();
        writeln!(
            asm,
            "    dw {auto_data_seg}                                ; +0x0E auto_data_segment (1-based)"
        )
        .unwrap();
        writeln!(asm, "    dw 0x0100                           ; +0x10 heap_size").unwrap();
        writeln!(asm, "    dw __stack_size                     ; +0x12 stack_size").unwrap();
        writeln!(asm, "    dw 0                                ; +0x14 reg_ip").unwrap();
        writeln!(asm, "    dw 1                                ; +0x16 reg_cs (1-based seg 1)").unwrap();
        writeln!(asm, "    dw 0                                ; +0x18 reg_sp").unwrap();
        writeln!(asm, "    dw {auto_data_seg}                                ; +0x1A reg_ss").unwrap();
        writeln!(asm, "    dw {auto_data_seg}                                ; +0x1C num_segments").unwrap();
        writeln!(asm, "    dw 0                                ; +0x1E num_modules").unwrap();
        writeln!(asm, "    dw 0                                ; +0x20 non_resident_name_table_size")
            .unwrap();
        writeln!(asm, "    dw 64                               ; +0x22 segment_table_offset").unwrap();
        writeln!(
            asm,
            "    dw 0, 0, 0, 0                       ; +0x24..0x2B resource/resname/modref/impname"
        )
        .unwrap();
        writeln!(asm, "    dd 0                                ; +0x2C non_resident_name_table_offset")
            .unwrap();
        writeln!(asm, "    dw 0                                ; +0x30 num_movable_entries").unwrap();
        writeln!(asm, "    dw 4                                ; +0x32 file_alignment_shift_count (16B)")
            .unwrap();
        writeln!(asm, "    dw 0                                ; +0x34 num_resource_entries").unwrap();
        writeln!(asm, "    db 1, 0                             ; +0x36 NETARGET_OS2, os2_flags").unwrap();
        writeln!(asm, "    dw 0, 0, 0                          ; +0x38..0x3D thunks/swap").unwrap();
        writeln!(asm, "    db 0, 0                             ; +0x3E..0x3F win rev/ver").unwrap();
        // Segment table at 0x80 ((num_segs + 1) * 8 bytes)
        let mut off_expr = String::from("__hdr_size");
        for s in 0..num_segs {
            writeln!(asm, "    dw (({off_expr}) >> 4), __text{s}_size, 0x0040, __text{s}_size").unwrap();
            write!(off_expr, " + __text{s}_padded").unwrap();
        }
        writeln!(asm, "    dw (({off_expr}) >> 4), __data_size, 0x0141, (__data_size + 512)").unwrap();
        writeln!(asm, "    align 16, db 0").unwrap();
        writeln!(asm, "__hdr_end:").unwrap();
        writeln!(asm, "__hdr_size equ (__hdr_end - __hdr_start)\n").unwrap();
        writeln!(asm, "section text0 follows=hdr align=1 vstart=0").unwrap();
    }

    // Segment 0: entry, runtime, far-call adapted imports, far runtime trampolines, __init_data, seg-0 funcs
    writeln!(asm, "__text0_start:").unwrap();
    asm.push_str(elks_multiseg_entry(!is_ne));
    asm.push_str(ELKS_MULTISEG_INIT);
    asm.push_str(RUNTIME_MATH);
    asm.push('\n');

    writeln!(asm, "__entry_start:").unwrap();
    if let Some(s) = m.start_func {
        if s != entry_idx {
            writeln!(asm, "    call far [{}]", fptr_symbol(m, s)).unwrap();
        }
    }
    writeln!(asm, "    call far [{}]", fptr_symbol(m, entry_idx)).unwrap();
    writeln!(asm, "    ret\n").unwrap();

    for name in used_imports {
        let raw = emit_import(name, OutputFormat::Elks).unwrap();
        asm.push_str(&adapt_import_for_far_call(raw.as_ref()));
        asm.push('\n');
    }

    // Far-call trampolines in seg 0 for `__rt_*` helpers called from segments 1..num_segs.
    for rt_name in &used_far_rt {
        writeln!(asm, "__far_rt_{rt_name}:\n    call __rt_{rt_name}\n    retf").unwrap();
    }
    asm.push('\n');

    emit_init_data(&mut asm, m, total_data_bytes, OutputFormat::Elks);

    for body in &seg_funcs[0] {
        asm.push_str(body);
    }
    if !is_ne {
        writeln!(asm, "align 16, db 0").unwrap();
        writeln!(asm, "__text0_end:\n").unwrap();
    } else {
        writeln!(asm, "align 2, db 0").unwrap();
        writeln!(asm, "__text0_end:").unwrap();
        writeln!(asm, "align 16, db 0").unwrap();
        writeln!(asm, "__text0_pad_end:\n").unwrap();
    }

    // Code segments 1..num_segs
    for (s, bodies) in seg_funcs.iter().enumerate().skip(1) {
        writeln!(asm, "section text{s} follows=text{} align=1 vstart=0", s - 1).unwrap();
        writeln!(asm, "__text{s}_start:").unwrap();
        writeln!(asm, "__trap_s{s}:\n    jmp  far [__fptr_trap]\n").unwrap();
        for body in bodies {
            asm.push_str(body);
        }
        writeln!(asm, "align 2, db 0").unwrap();
        writeln!(asm, "__text{s}_end:").unwrap();
        if is_ne {
            writeln!(asm, "align 16, db 0").unwrap();
            writeln!(asm, "__text{s}_pad_end:").unwrap();
        }
        asm.push('\n');
    }

    // Data segment (DS == SS)
    writeln!(asm, "section data follows=text{} align=1 vstart=0", num_segs - 1).unwrap();
    asm.push_str(ELKS_DATA_PREAMBLE);
    writeln!(asm, "align 2").unwrap();
    writeln!(asm, "__cs_table:").unwrap();
    writeln!(asm, "    times {num_segs} dw 0").unwrap();
    writeln!(asm, "__far_ptr_start:").unwrap();
    writeln!(asm, "__fptr_trap: dw __trap, 0").unwrap();
    for name in used_imports {
        writeln!(asm, "__fptr_imp_{name}: dw __imp_{name}, 0").unwrap();
    }
    for rt_name in &used_far_rt {
        writeln!(asm, "__fptr_rt_{rt_name}: dw __far_rt_{rt_name}, 0").unwrap();
    }
    for (def_idx, &s) in seg_of.iter().enumerate() {
        let func_idx = (m.imports.len() + def_idx) as u32;
        writeln!(asm, "__fptr_func_{func_idx}: dw __func_{func_idx}, {s}").unwrap();
    }
    writeln!(asm, "__table_len equ {table_len}").unwrap();
    writeln!(asm, "__table_funcs:").unwrap();
    for entry in &table_entries {
        match entry {
            Some(fidx) => {
                let s = if (*fidx as usize) < m.imports.len() {
                    0
                } else {
                    seg_of[*fidx as usize - m.imports.len()]
                };
                writeln!(asm, "    dw {}, {s}", func_symbol(m, *fidx)).unwrap();
            }
            None => writeln!(asm, "    dw __trap, 0").unwrap(),
        }
    }
    writeln!(asm, "__far_ptr_end:\n").unwrap();

    emit_table_types_and_globals(&mut asm, m, &table_entries)?;

    for (di, seg) in m.data.iter().enumerate() {
        if seg.bytes.is_empty() {
            continue;
        }
        writeln!(asm, "__data_{di}:").unwrap();
        for chunk in seg.bytes.chunks(16) {
            let hex: Vec<String> = chunk.iter().map(|b| format!("0x{b:02X}")).collect();
            writeln!(asm, "    db {}", hex.join(", ")).unwrap();
        }
    }
    writeln!(asm, "align 2, db 0").unwrap();
    writeln!(asm, "__data_end:").unwrap();
    writeln!(asm, "__elks_buf   equ (__data_end - __data_base)").unwrap();
    for s in 0..num_segs {
        writeln!(asm, "__text{s}_size equ (__text{s}_end - __text{s}_start)").unwrap();
        if is_ne {
            writeln!(asm, "__text{s}_padded equ (__text{s}_pad_end - __text{s}_start)").unwrap();
        }
    }
    writeln!(asm, "__data_size  equ (__data_end - __data_base)").unwrap();
    writeln!(asm, "__stack_size equ {HW_STACK_BYTES}").unwrap();

    if is_ne {
        // OS/2 NE relocation table immediately following the data segment bytes!
        writeln!(asm, "\nsection reloc follows=data align=1 vstart=0").unwrap();
        writeln!(asm, "    dw {num_segs}                                ; ne_reloc_num").unwrap();
        for s in 0..num_segs {
            writeln!(asm, "    db 2, 0\n    dw __cs_table + {}\n    db {}, 0\n    dw 0", s * 2, s + 1)
                .unwrap();
        }
    }

    Ok(asm)
}

/// Emits a multi-segment DOS MZ `.EXE` executable (`2..=8` code segments up to 512 KB)
/// using standard DOS MZ header relocations to patch `__cs_table` in `text0` (`DS = CS0`)
/// and far calls (`call far [__fptr_*]`) across code segments.
fn emit_exe_multiseg(
    m: &Module,
    entry_idx: u32,
    used_imports: &BTreeSet<String>,
    peephole: bool,
    mem_bounds: bool,
) -> Result<String, String> {
    const MAX_EXE_CODE_SEGS: usize = 8; // up to 512 KB code (bounded by 640 KB DOS RAM)

    let mut lbl_counter: u32 = 1;
    let mut func_bodies: Vec<String> = Vec::with_capacity(m.funcs.len());
    let mut func_ests: Vec<usize> = Vec::with_capacity(m.funcs.len());
    for (def_idx, body) in m.funcs.iter().enumerate() {
        let func_idx = (m.imports.len() + def_idx) as u32;
        let mut body_asm = String::new();
        emit_function(&mut body_asm, m, func_idx, body, &mut lbl_counter, true, mem_bounds)?;
        let final_body = if peephole { crate::peephole::optimize(&body_asm) } else { body_asm };
        func_ests.push(estimate_asm_bytes(&final_body));
        func_bodies.push(final_body);
    }

    let table_entries = build_table_entries(m);
    let table_len = table_entries.len();

    // Segment 0 holds startup + runtime vars + __cs_table + far pointer table +
    // indirect tables + globals + RUNTIME_MATH + DOS imports + far trampolines + __init_data.
    let mut seg0_overhead: usize = estimate_asm_bytes(RUNTIME_MATH)
        + 1600
        + (m.funcs.len() + used_imports.len() + table_len + 16) * 4
        + table_len * 2
        + m.globals.len() * 8;
    for name in used_imports {
        if let Some(raw) = emit_import(name, OutputFormat::Exe) {
            seg0_overhead += estimate_asm_bytes(raw.as_ref());
        }
    }

    let pack = |seg_cap: usize, scale_pct: usize| -> Option<(usize, Vec<usize>)> {
        let mut order: Vec<usize> = (0..func_ests.len()).collect();
        order.sort_by(|&a, &b| func_ests[b].cmp(&func_ests[a]));
        for k in 2..=MAX_EXE_CODE_SEGS {
            let mut used = vec![32usize; k];
            used[0] = seg0_overhead * scale_pct / 100;
            if used[0] > seg_cap {
                return None;
            }
            let mut seg_of = vec![0usize; func_ests.len()];
            let mut ok = true;
            for &i in &order {
                let est = func_ests[i] * scale_pct / 100;
                let best = (0..k).filter(|&s| used[s] + est <= seg_cap).max_by_key(|&s| seg_cap - used[s]);
                if let Some(s) = best {
                    used[s] += est;
                    seg_of[i] = s;
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                return Some((k, seg_of));
            }
        }
        None
    };

    let total_est: usize = func_ests.iter().sum();
    let max_est: usize = func_ests.iter().copied().max().unwrap_or(0);
    let (num_segs, mut seg_of) = pack(62_000, 100)
        .or_else(|| pack(63_500, 90))
        .or_else(|| pack(64_200, 80))
        .or_else(|| pack(64_800, 72))
        .or_else(|| pack(65_000, 66))
        .ok_or_else(|| {
            format!(
                "DOS .EXE program exceeds {MAX_EXE_CODE_SEGS}-segment ({} KB) multi-segment code limit (est total={total_est} B across {} funcs, largest={max_est} B)",
                MAX_EXE_CODE_SEGS * 64,
                func_ests.len()
            )
        })?;

    if !seg_of.contains(&1) && !seg_of.is_empty() {
        *seg_of.last_mut().unwrap() = 1;
    }

    let mut used_far_rt: BTreeSet<String> = BTreeSet::new();
    let mut seg_funcs: Vec<Vec<String>> = vec![Vec::new(); num_segs];
    for (def_idx, body) in func_bodies.into_iter().enumerate() {
        let s = seg_of[def_idx];
        if s == 0 {
            seg_funcs[0].push(body);
        } else {
            seg_funcs[s].push(rewrite_far_seg_body(&body, s, &mut used_far_rt));
        }
    }

    let total_data_bytes: usize = m.data.iter().map(|s| s.bytes.len()).sum();
    let hdr_paras = (28 + num_segs * 4).div_ceil(16);
    let hdr_bytes = hdr_paras * 16;

    let mut asm = String::with_capacity(128 * 1024);
    writeln!(asm, "; ============================================================================").unwrap();
    writeln!(
        asm,
        "; Generated by wasm86: #![no_std] Rust -> pure Intel 8086 DOS MZ .EXE ({num_segs} code segs)"
    )
    .unwrap();
    writeln!(asm, "; ============================================================================").unwrap();
    writeln!(asm, "BITS 16").unwrap();
    writeln!(asm, "CPU 8086\n").unwrap();

    // Standard DOS MZ header with `num_segs` segment relocations patching `__cs_table`.
    writeln!(asm, "section .hdr start=0 vstart=0").unwrap();
    writeln!(asm, "__hdr_start:").unwrap();
    writeln!(asm, "    db \"MZ\"").unwrap();
    writeln!(asm, "    dw __exe_size % 512                 ; bytes on last 512-byte page").unwrap();
    writeln!(asm, "    dw (__exe_size + 511) / 512         ; total 512-byte pages").unwrap();
    writeln!(asm, "    dw {num_segs}                                ; relocation entries").unwrap();
    writeln!(asm, "    dw {hdr_paras}                                ; header size in paragraphs").unwrap();
    writeln!(asm, "    dw (__stack_size + 15) / 16         ; minimum extra paragraphs (stack)").unwrap();
    writeln!(asm, "    dw 0xFFFF                           ; maximum extra paragraphs").unwrap();
    writeln!(asm, "    dw __stack_para                     ; initial SS (relative to load_seg)").unwrap();
    writeln!(asm, "    dw __stack_size                     ; initial SP").unwrap();
    writeln!(asm, "    dw 0                                ; checksum").unwrap();
    writeln!(asm, "    dw 0                                ; initial IP (entry at text0:0000)").unwrap();
    writeln!(asm, "    dw 0                                ; initial CS (text0)").unwrap();
    writeln!(asm, "    dw 0x001C                           ; relocation table offset").unwrap();
    writeln!(asm, "    dw 0                                ; overlay number").unwrap();
    for s in 0..num_segs {
        writeln!(asm, "    dw __cs_table + {}, 0               ; reloc seg {s}", s * 2).unwrap();
    }
    writeln!(asm, "    times {hdr_bytes} - ($ - $$) db 0\n").unwrap();

    // Segment 0 (`text0`): entry, DOS runtime vars, __cs_table, far pointers, tables,
    // globals, RUNTIME_MATH, far-adapted DOS imports, far trampolines, __init_data, seg-0 funcs.
    writeln!(asm, "section text0 follows=.hdr align=16 vstart=0").unwrap();
    writeln!(asm, "__text0_start:").unwrap();
    asm.push_str(EXE_MULTISEG_INIT);
    asm.push_str(DOS_RUNTIME_HEAD);
    writeln!(asm, "align 2").unwrap();
    writeln!(asm, "__cs_table:").unwrap();
    for s in 0..num_segs {
        writeln!(asm, "    dw __text{s}_para").unwrap();
    }
    writeln!(asm, "__far_ptr_start:").unwrap();
    writeln!(asm, "__fptr_trap: dw __trap, 0").unwrap();
    for name in used_imports {
        writeln!(asm, "__fptr_imp_{name}: dw __imp_{name}, 0").unwrap();
    }
    for rt_name in &used_far_rt {
        writeln!(asm, "__fptr_rt_{rt_name}: dw __far_rt_{rt_name}, 0").unwrap();
    }
    for (def_idx, &s) in seg_of.iter().enumerate() {
        let func_idx = (m.imports.len() + def_idx) as u32;
        writeln!(asm, "__fptr_func_{func_idx}: dw __func_{func_idx}, {s}").unwrap();
    }
    writeln!(asm, "__table_len equ {table_len}").unwrap();
    writeln!(asm, "__table_funcs:").unwrap();
    for entry in &table_entries {
        match entry {
            Some(fidx) => {
                let s = if (*fidx as usize) < m.imports.len() {
                    0
                } else {
                    seg_of[*fidx as usize - m.imports.len()]
                };
                writeln!(asm, "    dw {}, {s}", func_symbol(m, *fidx)).unwrap();
            }
            None => writeln!(asm, "    dw __trap, 0").unwrap(),
        }
    }
    writeln!(asm, "__far_ptr_end:\n").unwrap();

    emit_table_types_and_globals(&mut asm, m, &table_entries)?;

    asm.push_str(RUNTIME_MATH);
    asm.push('\n');

    writeln!(asm, "__entry_start:").unwrap();
    if let Some(s) = m.start_func {
        if s != entry_idx {
            writeln!(asm, "    call far [{}]", fptr_symbol(m, s)).unwrap();
        }
    }
    writeln!(asm, "    call far [{}]", fptr_symbol(m, entry_idx)).unwrap();
    writeln!(asm, "    ret\n").unwrap();

    for name in used_imports {
        let raw = emit_import(name, OutputFormat::Exe).unwrap();
        asm.push_str(&adapt_import_for_far_call(raw.as_ref()));
        asm.push('\n');
    }

    for rt_name in &used_far_rt {
        writeln!(asm, "__far_rt_{rt_name}:\n    call __rt_{rt_name}\n    retf").unwrap();
    }
    asm.push('\n');

    emit_init_data(&mut asm, m, total_data_bytes, OutputFormat::Exe);

    for body in &seg_funcs[0] {
        asm.push_str(body);
    }
    writeln!(asm, "align 16, db 0").unwrap();
    writeln!(asm, "__text0_end:\n").unwrap();

    // Code segments 1..num_segs
    for (s, bodies) in seg_funcs.iter().enumerate().skip(1) {
        writeln!(asm, "section text{s} follows=text{} align=16 vstart=0", s - 1).unwrap();
        writeln!(asm, "__text{s}_start:").unwrap();
        writeln!(asm, "__trap_s{s}:\n    jmp  far [__fptr_trap]\n").unwrap();
        for body in bodies {
            asm.push_str(body);
        }
        writeln!(asm, "align 16, db 0").unwrap();
        writeln!(asm, "__text{s}_end:\n").unwrap();
    }

    // Active WASM init data segment
    writeln!(asm, "section .data follows=text{} align=16 vstart=0", num_segs - 1).unwrap();
    writeln!(asm, "__data_base:").unwrap();
    for (di, seg) in m.data.iter().enumerate() {
        if seg.bytes.is_empty() {
            continue;
        }
        writeln!(asm, "__data_{di}:").unwrap();
        for chunk in seg.bytes.chunks(16) {
            let hex: Vec<String> = chunk.iter().map(|b| format!("0x{b:02X}")).collect();
            writeln!(asm, "    db {}", hex.join(", ")).unwrap();
        }
    }
    writeln!(asm, "align 16, db 0").unwrap();
    writeln!(asm, "__data_end:\n").unwrap();

    // Pure-scalar paragraph offsets and sizes
    let mut sum_expr = String::new();
    for s in 0..num_segs {
        writeln!(asm, "__text{s}_size equ (__text{s}_end - __text{s}_start)").unwrap();
        if s == 0 {
            writeln!(asm, "__text0_para equ 0").unwrap();
            sum_expr.push_str("__text0_size");
        } else {
            writeln!(asm, "__text{s}_para equ ({sum_expr}) >> 4").unwrap();
            write!(sum_expr, " + __text{s}_size").unwrap();
        }
    }
    writeln!(asm, "__code_total equ ({sum_expr})").unwrap();
    writeln!(asm, "__data_size  equ (__data_end - __data_base)").unwrap();
    writeln!(asm, "__exe_size   equ {hdr_bytes} + __code_total + __data_size").unwrap();
    writeln!(asm, "__data_para  equ __code_total >> 4").unwrap();
    writeln!(asm, "__stack_para equ (__code_total + __data_size) >> 4").unwrap();
    writeln!(asm, "__stack_size equ {HW_STACK_BYTES}").unwrap();

    Ok(asm)
}

fn stack_words(val_stack: &[ValType]) -> usize {
    val_stack.iter().map(|t| t.words()).sum()
}

fn pop_ty(val_stack: &mut Vec<ValType>, expected: ValType, func_idx: u32) -> Result<(), String> {
    let got = val_stack.pop().ok_or_else(|| format!("operand stack underflow in func #{func_idx}"))?;
    if got != expected {
        return Err(format!("type mismatch in func #{func_idx}: expected {expected:?}, got {got:?}"));
    }
    Ok(())
}

fn pop_any(val_stack: &mut Vec<ValType>, func_idx: u32) -> Result<ValType, String> {
    val_stack.pop().ok_or_else(|| format!("operand stack underflow in func #{func_idx}"))
}

fn fmt_bp(off: i32) -> String {
    if off >= 0 {
        format!("bp+{off}")
    } else {
        format!("bp{off}")
    }
}

/// Emits popping the `i32` base address from the 8086 stack, optionally validating
/// `u32(base) + offset + access_bytes <= 65536` (ES already holds linear memory),
/// and setting `BX = base_lo + offset`.
fn emit_mem_addr(asm: &mut String, offset: u32, access_bytes: u32, lbl: &mut u32, mem_bounds: bool) {
    writeln!(asm, "    pop  bx").unwrap();
    writeln!(asm, "    pop  dx").unwrap();
    if !mem_bounds {
        if offset != 0 {
            writeln!(asm, "    add  bx, 0x{:04X}", offset as u16).unwrap();
        }
        return;
    }
    if offset > 65536 - access_bytes {
        writeln!(asm, "    jmp  near __trap").unwrap();
        return;
    }
    let max_base = 65536u32 - access_bytes - offset;
    let ok_l = fresh_lbl(lbl);
    writeln!(asm, "    test dx, dx").unwrap();
    if max_base < 0xFFFF {
        let trap_l = fresh_lbl(lbl);
        writeln!(asm, "    jnz  .L{trap_l}").unwrap();
        writeln!(asm, "    cmp  bx, 0x{:04X}", max_base).unwrap();
        writeln!(asm, "    jbe  .L{ok_l}").unwrap();
        writeln!(asm, ".L{trap_l}:").unwrap();
    } else {
        // max_base == 0xFFFF (1-byte access at offset 0): any 16-bit BX is valid when DX == 0!
        writeln!(asm, "    jz   .L{ok_l}").unwrap();
    }
    writeln!(asm, "    jmp  near __trap").unwrap();
    writeln!(asm, ".L{ok_l}:").unwrap();
    if offset != 0 {
        writeln!(asm, "    add  bx, 0x{:04X}", offset as u16).unwrap();
    }
}

fn emit_pop_tmp64_b_a(asm: &mut String) {
    writeln!(asm, "    pop  word [__tmp64_b+0]").unwrap();
    writeln!(asm, "    pop  word [__tmp64_b+2]").unwrap();
    writeln!(asm, "    pop  word [__tmp64_b+4]").unwrap();
    writeln!(asm, "    pop  word [__tmp64_b+6]").unwrap();
    writeln!(asm, "    pop  word [__tmp64_a+0]").unwrap();
    writeln!(asm, "    pop  word [__tmp64_a+2]").unwrap();
    writeln!(asm, "    pop  word [__tmp64_a+4]").unwrap();
    writeln!(asm, "    pop  word [__tmp64_a+6]").unwrap();
}

fn emit_pop_tmp64_a(asm: &mut String) {
    writeln!(asm, "    pop  word [__tmp64_a+0]").unwrap();
    writeln!(asm, "    pop  word [__tmp64_a+2]").unwrap();
    writeln!(asm, "    pop  word [__tmp64_a+4]").unwrap();
    writeln!(asm, "    pop  word [__tmp64_a+6]").unwrap();
}

fn emit_push_tmp64_a(asm: &mut String) {
    writeln!(asm, "    push word [__tmp64_a+6]").unwrap();
    writeln!(asm, "    push word [__tmp64_a+4]").unwrap();
    writeln!(asm, "    push word [__tmp64_a+2]").unwrap();
    writeln!(asm, "    push word [__tmp64_a+0]").unwrap();
}

fn emit_cmp32_or_fuse(
    asm: &mut String,
    kind: Cmp32Kind,
    fuse: bool,
    fused: &mut Option<Cond>,
    lbl: &mut u32,
) {
    if fuse {
        writeln!(asm, "    pop  bx\n    pop  cx\n    pop  ax\n    pop  dx").unwrap();
        *fused = Some(Cond::Cmp(kind));
    } else {
        emit_cmp32(asm, kind, lbl);
    }
}

fn emit_cmp32(asm: &mut String, kind: Cmp32Kind, lbl: &mut u32) {
    // Stack: [..., a: i32, b: i32] -> pop b into CX:BX, pop a into DX:AX
    writeln!(asm, "    pop  bx").unwrap();
    writeln!(asm, "    pop  cx").unwrap();
    writeln!(asm, "    pop  ax").unwrap();
    writeln!(asm, "    pop  dx").unwrap();

    match kind {
        Cmp32Kind::Eq | Cmp32Kind::Ne => {
            let done_l = fresh_lbl(lbl);
            writeln!(asm, "    sub  ax, bx").unwrap();
            writeln!(asm, "    xor  dx, cx").unwrap();
            writeln!(asm, "    or   ax, dx").unwrap();
            if matches!(kind, Cmp32Kind::Eq) {
                // If zero (equal) -> 1, else 0
                writeln!(asm, "    mov  ax, 1").unwrap();
                writeln!(asm, "    jz   .L{done_l}").unwrap();
                writeln!(asm, "    xor  ax, ax").unwrap();
            } else {
                // If nonzero (not equal) -> 1, else 0
                writeln!(asm, "    mov  ax, 1").unwrap();
                writeln!(asm, "    jnz  .L{done_l}").unwrap();
                writeln!(asm, "    xor  ax, ax").unwrap();
            }
            writeln!(asm, ".L{done_l}:").unwrap();
            writeln!(asm, "    xor  dx, dx").unwrap();
            writeln!(asm, "    push dx").unwrap();
            writeln!(asm, "    push ax").unwrap();
        }
        Cmp32Kind::LtU | Cmp32Kind::GtU | Cmp32Kind::LeU | Cmp32Kind::GeU => {
            let true_l = fresh_lbl(lbl);
            let done_l = fresh_lbl(lbl);
            writeln!(asm, "    call __rt_cmp32_u").unwrap();
            let jcc = match kind {
                Cmp32Kind::LtU => "jb",
                Cmp32Kind::GtU => "ja",
                Cmp32Kind::LeU => "jbe",
                Cmp32Kind::GeU => "jae",
                _ => unreachable!(),
            };
            writeln!(asm, "    {jcc}  .L{true_l}").unwrap();
            writeln!(asm, "    xor  ax, ax").unwrap();
            writeln!(asm, "    jmp  short .L{done_l}").unwrap();
            writeln!(asm, ".L{true_l}:").unwrap();
            writeln!(asm, "    mov  ax, 1").unwrap();
            writeln!(asm, ".L{done_l}:").unwrap();
            writeln!(asm, "    xor  dx, dx").unwrap();
            writeln!(asm, "    push dx").unwrap();
            writeln!(asm, "    push ax").unwrap();
        }
        Cmp32Kind::LtS | Cmp32Kind::GtS | Cmp32Kind::LeS | Cmp32Kind::GeS => {
            let true_l = fresh_lbl(lbl);
            let done_l = fresh_lbl(lbl);
            writeln!(asm, "    call __rt_cmp32_s").unwrap();
            writeln!(asm, "    cmp  al, 0").unwrap();
            let jcc = match kind {
                Cmp32Kind::LtS => "jl",
                Cmp32Kind::GtS => "jg",
                Cmp32Kind::LeS => "jle",
                Cmp32Kind::GeS => "jge",
                _ => unreachable!(),
            };
            writeln!(asm, "    {jcc}  .L{true_l}").unwrap();
            writeln!(asm, "    xor  ax, ax").unwrap();
            writeln!(asm, "    jmp  short .L{done_l}").unwrap();
            writeln!(asm, ".L{true_l}:").unwrap();
            writeln!(asm, "    mov  ax, 1").unwrap();
            writeln!(asm, ".L{done_l}:").unwrap();
            writeln!(asm, "    xor  dx, dx").unwrap();
            writeln!(asm, "    push dx").unwrap();
            writeln!(asm, "    push ax").unwrap();
        }
    }
}

fn emit_cmp64(asm: &mut String, kind: Cmp64Kind, lbl: &mut u32) {
    emit_pop_tmp64_b_a(asm);
    let true_l = fresh_lbl(lbl);
    let done_l = fresh_lbl(lbl);

    match kind {
        Cmp64Kind::Eq | Cmp64Kind::Ne | Cmp64Kind::LtU | Cmp64Kind::GtU | Cmp64Kind::LeU | Cmp64Kind::GeU => {
            writeln!(asm, "    call __rt_cmp64_u").unwrap();
            let jcc = match kind {
                Cmp64Kind::Eq => "je",
                Cmp64Kind::Ne => "jne",
                Cmp64Kind::LtU => "jb",
                Cmp64Kind::GtU => "ja",
                Cmp64Kind::LeU => "jbe",
                Cmp64Kind::GeU => "jae",
                _ => unreachable!(),
            };
            writeln!(asm, "    {jcc}  .L{true_l}").unwrap();
        }
        Cmp64Kind::LtS | Cmp64Kind::GtS | Cmp64Kind::LeS | Cmp64Kind::GeS => {
            writeln!(asm, "    call __rt_cmp64_s").unwrap();
            writeln!(asm, "    cmp  al, 0").unwrap();
            let jcc = match kind {
                Cmp64Kind::LtS => "jl",
                Cmp64Kind::GtS => "jg",
                Cmp64Kind::LeS => "jle",
                Cmp64Kind::GeS => "jge",
                _ => unreachable!(),
            };
            writeln!(asm, "    {jcc}  .L{true_l}").unwrap();
        }
    }
    writeln!(asm, "    xor  ax, ax").unwrap();
    writeln!(asm, "    jmp  short .L{done_l}").unwrap();
    writeln!(asm, ".L{true_l}:").unwrap();
    writeln!(asm, "    mov  ax, 1").unwrap();
    writeln!(asm, ".L{done_l}:").unwrap();
    writeln!(asm, "    xor  dx, dx").unwrap();
    writeln!(asm, "    push dx").unwrap();
    writeln!(asm, "    push ax").unwrap();
}

fn emit_function(
    asm: &mut String,
    m: &Module,
    func_idx: u32,
    body: &FunctionBody,
    lbl: &mut u32,
    far_code: bool,
    mem_bounds: bool,
) -> Result<(), String> {
    let ftype =
        m.types.get(body.type_idx as usize).ok_or_else(|| format!("bad type index in func {func_idx}"))?;

    // Compute BP offsets for parameters and non-param locals.
    // Caller pushed param 0 first, ..., param K-1 last, then `call` pushed 2-byte IP
    // (or 4-byte CS:IP in far-call mode), then `push bp` pushed 2-byte BP ->
    // `[bp + 4]` (near) or `[bp + 6]` (far) is the lowest word of the last param!
    let total_param_bytes: i32 = ftype.params.iter().map(|t| t.bytes() as i32).sum();
    let mut locals = Vec::with_capacity(ftype.params.len() + body.locals.len());
    let param_base = if far_code { 6 } else { 4 };
    let mut cur_param_top = param_base + total_param_bytes;
    for &pty in &ftype.params {
        cur_param_top -= pty.bytes() as i32;
        locals.push(LocalSlot { ty: pty, bp_off: cur_param_top });
    }

    let mut local_frame_bytes: i32 = 0;
    for &lty in &body.locals {
        local_frame_bytes += lty.bytes() as i32;
        locals.push(LocalSlot { ty: lty, bp_off: -local_frame_bytes });
    }

    let reg_local = pick_register_local(&body.instructions, &locals);
    let reg_home = reg_local.map(|k| locals[k].bp_off);
    // SI and DI are callee-saved; these operations use them as scratch.
    let saves_si_di = reg_local.is_some()
        || body
            .instructions
            .iter()
            .any(|i| matches!(i, Instr::MemoryCopy | Instr::MemoryFill | Instr::I32DivU | Instr::I32RemU));
    // Caller's SI and DI, saved just below the locals.
    let saved_si = -(local_frame_bytes + 2);
    let saved_di = -(local_frame_bytes + 4);

    let ret_ty = ftype.results.first().copied();
    let func_end_lbl = fresh_lbl(lbl);
    let epilogue_lbl = fresh_lbl(lbl);

    writeln!(asm, "{FUNC_MARKER}{func_idx}: {:?} -> {:?} ----", ftype.params, ftype.results).unwrap();
    writeln!(asm, "{}:", func_symbol(m, func_idx)).unwrap();
    writeln!(asm, "    push bp").unwrap();
    writeln!(asm, "    mov  bp, sp").unwrap();
    if local_frame_bytes > 0 {
        // Zero-initialize non-param locals per WebAssembly spec!
        writeln!(asm, "    xor  ax, ax").unwrap();
        let words = local_frame_bytes / 2;
        if words <= 6 {
            for _ in 0..words {
                writeln!(asm, "    push ax").unwrap();
            }
        } else {
            writeln!(asm, "    mov  cx, {words}").unwrap();
            let zlbl = fresh_lbl(lbl);
            writeln!(asm, ".L{zlbl}:").unwrap();
            writeln!(asm, "    push ax").unwrap();
            writeln!(asm, "    loop .L{zlbl}").unwrap();
        }
    }
    if saves_si_di {
        writeln!(asm, "    push si\n    push di").unwrap();
    }
    if let Some(k) = reg_local {
        if k < ftype.params.len() {
            emit_reload_reg_local(asm, locals[k].bp_off);
        } else {
            writeln!(asm, "    xor  si, si\n    xor  di, di").unwrap();
        }
    }

    let mut val_stack: Vec<ValType> = Vec::new();
    let mut ctrl: Vec<CtrlFrame> = vec![CtrlFrame {
        kind: CtrlKind::Block,
        start_lbl: 0,
        end_lbl: func_end_lbl,
        result: ret_ty,
        base_len: 0,
        base_words: 0,
        unreachable: false,
    }];

    let mut fused: Option<Cond> = None;
    for (pc, instr) in body.instructions.iter().enumerate() {
        let is_unreach = ctrl.last().is_none_or(|f| f.unreachable);
        let next_branches =
            !is_unreach && matches!(body.instructions.get(pc + 1), Some(Instr::BrIf(_) | Instr::If(_)));

        match instr {
            Instr::Block(bt) => {
                let end_l = fresh_lbl(lbl);
                ctrl.push(CtrlFrame {
                    kind: CtrlKind::Block,
                    start_lbl: 0,
                    end_lbl: end_l,
                    result: *bt,
                    base_len: val_stack.len(),
                    base_words: stack_words(&val_stack),
                    unreachable: is_unreach,
                });
                continue;
            }
            Instr::Loop(bt) => {
                let start_l = fresh_lbl(lbl);
                let end_l = fresh_lbl(lbl);
                if !is_unreach {
                    writeln!(asm, ".L{start_l}:").unwrap();
                }
                ctrl.push(CtrlFrame {
                    kind: CtrlKind::Loop,
                    start_lbl: start_l,
                    end_lbl: end_l,
                    result: *bt,
                    base_len: val_stack.len(),
                    base_words: stack_words(&val_stack),
                    unreachable: is_unreach,
                });
                continue;
            }
            Instr::If(bt) => {
                let else_l = fresh_lbl(lbl);
                let end_l = fresh_lbl(lbl);
                if !is_unreach {
                    pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                    let cond = match fused.take() {
                        Some(c) => c,
                        None => {
                            writeln!(asm, "    pop  ax").unwrap();
                            writeln!(asm, "    pop  dx").unwrap();
                            Cond::Nez
                        }
                    };
                    // Short jump over a near JMP so else-targets >127 bytes away always assemble on 8086.
                    let skip_l = fresh_lbl(lbl);
                    emit_cond_false_jump(asm, cond.inverse(), skip_l, lbl);
                    writeln!(asm, "    jmp  near .L{else_l}").unwrap();
                    writeln!(asm, ".L{skip_l}:").unwrap();
                }
                ctrl.push(CtrlFrame {
                    kind: CtrlKind::If { else_lbl: else_l, has_else: false },
                    start_lbl: 0,
                    end_lbl: end_l,
                    result: *bt,
                    base_len: val_stack.len(),
                    base_words: stack_words(&val_stack),
                    unreachable: is_unreach,
                });
                continue;
            }
            Instr::Else => {
                let parent_unreach = ctrl.len() >= 2 && ctrl[ctrl.len() - 2].unreachable;
                let frame = ctrl.last_mut().ok_or_else(|| format!("stray `else` in func {func_idx}"))?;
                let CtrlKind::If { else_lbl, ref mut has_else } = frame.kind else {
                    return Err(format!("`else` outside `if` in func {func_idx}"));
                };
                *has_else = true;
                if !frame.unreachable {
                    writeln!(asm, "    jmp  near .L{}", frame.end_lbl).unwrap();
                }
                if !parent_unreach {
                    writeln!(asm, ".L{else_lbl}:").unwrap();
                }
                val_stack.truncate(frame.base_len);
                frame.unreachable = parent_unreach;
                continue;
            }
            Instr::End => {
                let frame = ctrl.pop().ok_or_else(|| format!("extra `end` in func {func_idx}"))?;
                let parent_unreach = ctrl.last().is_some_and(|p| p.unreachable);
                if let CtrlKind::If { else_lbl, has_else: false } = frame.kind {
                    if !parent_unreach {
                        writeln!(asm, ".L{else_lbl}:").unwrap();
                    }
                }
                if !parent_unreach {
                    writeln!(asm, ".L{}:", frame.end_lbl).unwrap();
                }
                val_stack.truncate(frame.base_len);
                if let Some(rty) = frame.result {
                    val_stack.push(rty);
                }
                continue;
            }
            _ if is_unreach => {
                // Skip dead instructions after unconditional branch/trap until Else or End.
                continue;
            }
            _ => {}
        }

        // Reachable non-structural instruction:
        match *instr {
            Instr::Unreachable => {
                writeln!(asm, "    jmp  near __trap").unwrap();
                ctrl.last_mut().unwrap().unreachable = true;
            }
            Instr::Nop => {}
            Instr::Br(depth) => {
                let cur_words = stack_words(&val_stack);
                let target = target_frame(&ctrl, depth, func_idx)?;
                emit_stack_unwind(asm, cur_words, target.base_words, target.branch_arity_words());
                writeln!(asm, "    jmp  near .L{}", target.branch_label()).unwrap();
                ctrl.last_mut().unwrap().unreachable = true;
            }
            Instr::BrIf(depth) => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                let cur_words = stack_words(&val_stack);
                let target = target_frame(&ctrl, depth, func_idx)?;
                let skip_l = fresh_lbl(lbl);
                let cond = match fused.take() {
                    Some(c) => c,
                    None => {
                        writeln!(asm, "    pop  ax").unwrap();
                        writeln!(asm, "    pop  dx").unwrap();
                        Cond::Nez
                    }
                };
                emit_cond_false_jump(asm, cond, skip_l, lbl);
                emit_stack_unwind(asm, cur_words, target.base_words, target.branch_arity_words());
                writeln!(asm, "    jmp  near .L{}", target.branch_label()).unwrap();
                writeln!(asm, ".L{skip_l}:").unwrap();
            }
            Instr::BrTable { ref targets, default } => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                let cur_words = stack_words(&val_stack);
                writeln!(asm, "    pop  ax").unwrap();
                writeln!(asm, "    pop  dx").unwrap();
                let def_tramp = fresh_lbl(lbl);
                let in_range_l = fresh_lbl(lbl);
                writeln!(asm, "    test dx, dx").unwrap();
                writeln!(asm, "    jnz  .L{in_range_l}_oob").unwrap();
                writeln!(asm, "    cmp  ax, {}", targets.len()).unwrap();
                writeln!(asm, "    jb   .L{in_range_l}").unwrap();
                writeln!(asm, ".L{in_range_l}_oob:").unwrap();
                writeln!(asm, "    jmp  near .L{def_tramp}").unwrap();
                writeln!(asm, ".L{in_range_l}:").unwrap();
                let tbl_lbl = fresh_lbl(lbl);
                writeln!(asm, "    mov  bx, ax").unwrap();
                writeln!(asm, "    shl  bx, 1").unwrap();
                writeln!(asm, "    jmp  [cs:.L{tbl_lbl}+bx]").unwrap();
                writeln!(asm, "align 2").unwrap();
                writeln!(asm, ".L{tbl_lbl}:").unwrap();
                let mut tramps = Vec::with_capacity(targets.len());
                for _ in targets {
                    let tl = fresh_lbl(lbl);
                    writeln!(asm, "    dw .L{tl}").unwrap();
                    tramps.push(tl);
                }
                for (&d, &tl) in targets.iter().zip(&tramps) {
                    let target = target_frame(&ctrl, d, func_idx)?;
                    writeln!(asm, ".L{tl}:").unwrap();
                    emit_stack_unwind(asm, cur_words, target.base_words, target.branch_arity_words());
                    writeln!(asm, "    jmp  near .L{}", target.branch_label()).unwrap();
                }
                let def_target = target_frame(&ctrl, default, func_idx)?;
                writeln!(asm, ".L{def_tramp}:").unwrap();
                emit_stack_unwind(asm, cur_words, def_target.base_words, def_target.branch_arity_words());
                writeln!(asm, "    jmp  near .L{}", def_target.branch_label()).unwrap();
                ctrl.last_mut().unwrap().unreachable = true;
            }
            Instr::Return => {
                let cur_words = stack_words(&val_stack);
                let root = &ctrl[0];
                emit_stack_unwind(asm, cur_words, 0, root.branch_arity_words());
                writeln!(asm, "    jmp  near .L{epilogue_lbl}").unwrap();
                ctrl.last_mut().unwrap().unreachable = true;
            }
            Instr::Call(callee) => {
                let cty = m.func_type(callee)?;
                for &pty in cty.params.iter().rev() {
                    pop_ty(&mut val_stack, pty, func_idx)?;
                }
                let arg_words: usize = cty.params.iter().map(|t| t.words()).sum();
                if far_code {
                    writeln!(asm, "    call far [{}]", fptr_symbol(m, callee)).unwrap();
                } else {
                    writeln!(asm, "    call {}", func_symbol(m, callee)).unwrap();
                }
                if arg_words > 0 {
                    writeln!(asm, "    add  sp, {}", arg_words * 2).unwrap();
                }
                if let Some(&rty) = cty.results.first() {
                    emit_push_retval(asm, rty);
                    val_stack.push(rty);
                }
            }
            Instr::CallIndirect { type_idx } => {
                let cty = m
                    .types
                    .get(type_idx as usize)
                    .ok_or_else(|| format!("bad type index {type_idx} in call_indirect"))?;
                let canon = m.types.iter().position(|t| t == cty).unwrap_or(0);
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                for &pty in cty.params.iter().rev() {
                    pop_ty(&mut val_stack, pty, func_idx)?;
                }
                writeln!(asm, "    pop  bx").unwrap();
                writeln!(asm, "    pop  dx").unwrap();
                writeln!(asm, "    test dx, dx").unwrap();
                let trap_l = fresh_lbl(lbl);
                let ok_l = fresh_lbl(lbl);
                writeln!(asm, "    jnz  .L{trap_l}").unwrap();
                writeln!(asm, "    cmp  bx, __table_len").unwrap();
                writeln!(asm, "    jae  .L{trap_l}").unwrap();
                writeln!(asm, "    shl  bx, 1").unwrap();
                writeln!(asm, "    cmp  word [__table_types+bx], {canon}").unwrap();
                writeln!(asm, "    je   .L{ok_l}").unwrap();
                writeln!(asm, ".L{trap_l}:").unwrap();
                writeln!(asm, "    jmp  near __trap").unwrap();
                writeln!(asm, ".L{ok_l}:").unwrap();
                let arg_words: usize = cty.params.iter().map(|t| t.words()).sum();
                if far_code {
                    writeln!(asm, "    shl  bx, 1").unwrap();
                    writeln!(asm, "    call far [__table_funcs+bx]").unwrap();
                } else {
                    writeln!(asm, "    call [__table_funcs+bx]").unwrap();
                }
                if arg_words > 0 {
                    writeln!(asm, "    add  sp, {}", arg_words * 2).unwrap();
                }
                if let Some(&rty) = cty.results.first() {
                    emit_push_retval(asm, rty);
                    val_stack.push(rty);
                }
            }
            Instr::Drop => {
                let ty = pop_any(&mut val_stack, func_idx)?;
                writeln!(asm, "    add  sp, {}", ty.bytes()).unwrap();
            }
            Instr::Select => {
                // [..., val1: T, val2: T, cond: i32] -> [..., (cond != 0 ? val1 : val2): T]
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                let ty2 = pop_any(&mut val_stack, func_idx)?;
                let ty1 = pop_any(&mut val_stack, func_idx)?;
                if ty1 != ty2 {
                    return Err(format!("select operand mismatch in func #{func_idx}: {ty1:?} vs {ty2:?}"));
                }
                writeln!(asm, "    pop  ax").unwrap();
                writeln!(asm, "    pop  dx").unwrap();
                writeln!(asm, "    or   ax, dx").unwrap();
                let keep1_l = fresh_lbl(lbl);
                match ty1 {
                    ValType::I32 => {
                        writeln!(asm, "    pop  bx").unwrap();
                        writeln!(asm, "    pop  cx").unwrap();
                        writeln!(asm, "    jnz  .L{keep1_l}").unwrap();
                        writeln!(asm, "    add  sp, 4").unwrap();
                        writeln!(asm, "    push cx").unwrap();
                        writeln!(asm, "    push bx").unwrap();
                        writeln!(asm, ".L{keep1_l}:").unwrap();
                    }
                    ValType::I64 => {
                        emit_pop_tmp64_a(asm);
                        writeln!(asm, "    jnz  .L{keep1_l}").unwrap();
                        writeln!(asm, "    add  sp, 8").unwrap();
                        emit_push_tmp64_a(asm);
                        writeln!(asm, ".L{keep1_l}:").unwrap();
                    }
                }
                val_stack.push(ty1);
            }

            // ---- Locals & Globals ----
            Instr::LocalGet(idx) => {
                let slot = *locals
                    .get(idx as usize)
                    .ok_or_else(|| format!("local.get {idx} out of bounds in func #{func_idx}"))?;
                match slot.ty {
                    ValType::I32 if reg_local == Some(idx as usize) => {
                        writeln!(asm, "    push di\n    push si").unwrap();
                    }
                    ValType::I32 => {
                        writeln!(asm, "    push word [{}]", fmt_bp(slot.bp_off + 2)).unwrap();
                        writeln!(asm, "    push word [{}]", fmt_bp(slot.bp_off)).unwrap();
                    }
                    ValType::I64 => {
                        writeln!(asm, "    push word [{}]", fmt_bp(slot.bp_off + 6)).unwrap();
                        writeln!(asm, "    push word [{}]", fmt_bp(slot.bp_off + 4)).unwrap();
                        writeln!(asm, "    push word [{}]", fmt_bp(slot.bp_off + 2)).unwrap();
                        writeln!(asm, "    push word [{}]", fmt_bp(slot.bp_off)).unwrap();
                    }
                }
                val_stack.push(slot.ty);
            }
            Instr::LocalSet(idx) => {
                let slot = *locals
                    .get(idx as usize)
                    .ok_or_else(|| format!("local.set {idx} out of bounds in func #{func_idx}"))?;
                pop_ty(&mut val_stack, slot.ty, func_idx)?;
                match slot.ty {
                    ValType::I32 if reg_local == Some(idx as usize) => {
                        writeln!(asm, "    pop  si\n    pop  di").unwrap();
                    }
                    ValType::I32 => {
                        writeln!(asm, "    pop  word [{}]", fmt_bp(slot.bp_off)).unwrap();
                        writeln!(asm, "    pop  word [{}]", fmt_bp(slot.bp_off + 2)).unwrap();
                    }
                    ValType::I64 => {
                        writeln!(asm, "    pop  word [{}]", fmt_bp(slot.bp_off)).unwrap();
                        writeln!(asm, "    pop  word [{}]", fmt_bp(slot.bp_off + 2)).unwrap();
                        writeln!(asm, "    pop  word [{}]", fmt_bp(slot.bp_off + 4)).unwrap();
                        writeln!(asm, "    pop  word [{}]", fmt_bp(slot.bp_off + 6)).unwrap();
                    }
                }
            }
            Instr::LocalTee(idx) => {
                let slot = *locals
                    .get(idx as usize)
                    .ok_or_else(|| format!("local.tee {idx} out of bounds in func #{func_idx}"))?;
                pop_ty(&mut val_stack, slot.ty, func_idx)?;
                match slot.ty {
                    ValType::I32 if reg_local == Some(idx as usize) => {
                        writeln!(asm, "    pop  ax\n    pop  dx\n    mov  si, ax\n    mov  di, dx\n    push dx\n    push ax")
                            .unwrap();
                    }
                    ValType::I32 => {
                        writeln!(asm, "    pop  ax").unwrap();
                        writeln!(asm, "    pop  dx").unwrap();
                        writeln!(asm, "    mov  [{}], ax", fmt_bp(slot.bp_off)).unwrap();
                        writeln!(asm, "    mov  [{}], dx", fmt_bp(slot.bp_off + 2)).unwrap();
                        writeln!(asm, "    push dx").unwrap();
                        writeln!(asm, "    push ax").unwrap();
                    }
                    ValType::I64 => {
                        for k in [0i32, 2, 4, 6] {
                            writeln!(asm, "    pop  ax").unwrap();
                            writeln!(asm, "    mov  [{}], ax", fmt_bp(slot.bp_off + k)).unwrap();
                        }
                        writeln!(asm, "    push word [{}]", fmt_bp(slot.bp_off + 6)).unwrap();
                        writeln!(asm, "    push word [{}]", fmt_bp(slot.bp_off + 4)).unwrap();
                        writeln!(asm, "    push word [{}]", fmt_bp(slot.bp_off + 2)).unwrap();
                        writeln!(asm, "    push word [{}]", fmt_bp(slot.bp_off)).unwrap();
                    }
                }
                val_stack.push(slot.ty);
            }
            Instr::GlobalGet(idx) => {
                let g = m
                    .globals
                    .get(idx as usize)
                    .ok_or_else(|| format!("global.get {idx} out of bounds in func #{func_idx}"))?;
                match g.ty {
                    ValType::I32 => {
                        writeln!(asm, "    push word [__global_{idx}+2]").unwrap();
                        writeln!(asm, "    push word [__global_{idx}+0]").unwrap();
                    }
                    ValType::I64 => {
                        writeln!(asm, "    push word [__global_{idx}+6]").unwrap();
                        writeln!(asm, "    push word [__global_{idx}+4]").unwrap();
                        writeln!(asm, "    push word [__global_{idx}+2]").unwrap();
                        writeln!(asm, "    push word [__global_{idx}+0]").unwrap();
                    }
                }
                val_stack.push(g.ty);
            }
            Instr::GlobalSet(idx) => {
                let g = m
                    .globals
                    .get(idx as usize)
                    .ok_or_else(|| format!("global.set {idx} out of bounds in func #{func_idx}"))?;
                pop_ty(&mut val_stack, g.ty, func_idx)?;
                match g.ty {
                    ValType::I32 => {
                        writeln!(asm, "    pop  word [__global_{idx}+0]").unwrap();
                        writeln!(asm, "    pop  word [__global_{idx}+2]").unwrap();
                    }
                    ValType::I64 => {
                        writeln!(asm, "    pop  word [__global_{idx}+0]").unwrap();
                        writeln!(asm, "    pop  word [__global_{idx}+2]").unwrap();
                        writeln!(asm, "    pop  word [__global_{idx}+4]").unwrap();
                        writeln!(asm, "    pop  word [__global_{idx}+6]").unwrap();
                    }
                }
            }

            // ---- Linear Memory Loads ----
            Instr::I32Load(off) => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_mem_addr(asm, off, 4, lbl, mem_bounds);
                writeln!(asm, "    push word [es:bx+2]").unwrap();
                writeln!(asm, "    push word [es:bx]").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I64Load(off) => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_mem_addr(asm, off, 8, lbl, mem_bounds);
                writeln!(asm, "    push word [es:bx+6]").unwrap();
                writeln!(asm, "    push word [es:bx+4]").unwrap();
                writeln!(asm, "    push word [es:bx+2]").unwrap();
                writeln!(asm, "    push word [es:bx]").unwrap();
                val_stack.push(ValType::I64);
            }
            Instr::I32Load8S(off) => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_mem_addr(asm, off, 1, lbl, mem_bounds);
                writeln!(asm, "    mov  al, [es:bx]").unwrap();
                writeln!(asm, "    cbw").unwrap();
                writeln!(asm, "    cwd").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32Load8U(off) => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_mem_addr(asm, off, 1, lbl, mem_bounds);
                writeln!(asm, "    xor  ax, ax").unwrap();
                writeln!(asm, "    xor  dx, dx").unwrap();
                writeln!(asm, "    mov  al, [es:bx]").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32Load16S(off) => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_mem_addr(asm, off, 2, lbl, mem_bounds);
                writeln!(asm, "    mov  ax, [es:bx]").unwrap();
                writeln!(asm, "    cwd").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32Load16U(off) => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_mem_addr(asm, off, 2, lbl, mem_bounds);
                writeln!(asm, "    mov  ax, [es:bx]").unwrap();
                writeln!(asm, "    xor  dx, dx").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I64Load8S(off) => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_mem_addr(asm, off, 1, lbl, mem_bounds);
                writeln!(asm, "    mov  al, [es:bx]").unwrap();
                writeln!(asm, "    cbw").unwrap();
                writeln!(asm, "    cwd").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push ax").unwrap();
                val_stack.push(ValType::I64);
            }
            Instr::I64Load8U(off) => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_mem_addr(asm, off, 1, lbl, mem_bounds);
                writeln!(asm, "    xor  ax, ax").unwrap();
                writeln!(asm, "    xor  dx, dx").unwrap();
                writeln!(asm, "    mov  al, [es:bx]").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push ax").unwrap();
                val_stack.push(ValType::I64);
            }
            Instr::I64Load16S(off) => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_mem_addr(asm, off, 2, lbl, mem_bounds);
                writeln!(asm, "    mov  ax, [es:bx]").unwrap();
                writeln!(asm, "    cwd").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push ax").unwrap();
                val_stack.push(ValType::I64);
            }
            Instr::I64Load16U(off) => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_mem_addr(asm, off, 2, lbl, mem_bounds);
                writeln!(asm, "    mov  ax, [es:bx]").unwrap();
                writeln!(asm, "    xor  dx, dx").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push ax").unwrap();
                val_stack.push(ValType::I64);
            }
            Instr::I64Load32S(off) => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_mem_addr(asm, off, 4, lbl, mem_bounds);
                writeln!(asm, "    mov  cx, [es:bx]").unwrap();
                writeln!(asm, "    mov  ax, [es:bx+2]").unwrap();
                writeln!(asm, "    cwd").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push ax").unwrap();
                writeln!(asm, "    push cx").unwrap();
                val_stack.push(ValType::I64);
            }
            Instr::I64Load32U(off) => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_mem_addr(asm, off, 4, lbl, mem_bounds);
                writeln!(asm, "    xor  dx, dx").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push word [es:bx+2]").unwrap();
                writeln!(asm, "    push word [es:bx]").unwrap();
                val_stack.push(ValType::I64);
            }

            // ---- Linear Memory Stores ----
            // Stack: [..., base: i32, val: T] -> pop val first, then base!
            Instr::I32Store(off) => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  ax").unwrap();
                writeln!(asm, "    pop  cx").unwrap();
                emit_mem_addr(asm, off, 4, lbl, mem_bounds);
                writeln!(asm, "    mov  [es:bx], ax").unwrap();
                writeln!(asm, "    mov  [es:bx+2], cx").unwrap();
            }
            Instr::I64Store(off) => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_pop_tmp64_a(asm);
                emit_mem_addr(asm, off, 8, lbl, mem_bounds);
                for k in [0usize, 2, 4, 6] {
                    writeln!(asm, "    mov  ax, [__tmp64_a+{k}]").unwrap();
                    writeln!(asm, "    mov  [es:bx+{k}], ax").unwrap();
                }
            }
            Instr::I32Store8(off) => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  ax").unwrap();
                writeln!(asm, "    pop  cx").unwrap();
                emit_mem_addr(asm, off, 1, lbl, mem_bounds);
                writeln!(asm, "    mov  [es:bx], al").unwrap();
            }
            Instr::I32Store16(off) => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  ax").unwrap();
                writeln!(asm, "    pop  cx").unwrap();
                emit_mem_addr(asm, off, 2, lbl, mem_bounds);
                writeln!(asm, "    mov  [es:bx], ax").unwrap();
            }
            Instr::I64Store8(off) => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  ax").unwrap();
                writeln!(asm, "    add  sp, 6").unwrap();
                emit_mem_addr(asm, off, 1, lbl, mem_bounds);
                writeln!(asm, "    mov  [es:bx], al").unwrap();
            }
            Instr::I64Store16(off) => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  ax").unwrap();
                writeln!(asm, "    add  sp, 6").unwrap();
                emit_mem_addr(asm, off, 2, lbl, mem_bounds);
                writeln!(asm, "    mov  [es:bx], ax").unwrap();
            }
            Instr::I64Store32(off) => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  ax").unwrap();
                writeln!(asm, "    pop  cx").unwrap();
                writeln!(asm, "    add  sp, 4").unwrap();
                emit_mem_addr(asm, off, 4, lbl, mem_bounds);
                writeln!(asm, "    mov  [es:bx], ax").unwrap();
                writeln!(asm, "    mov  [es:bx+2], cx").unwrap();
            }

            // ---- Bulk Memory & Page Ops ----
            Instr::MemorySize => {
                writeln!(asm, "    xor  dx, dx").unwrap();
                writeln!(asm, "    mov  ax, 1").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::MemoryGrow => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                let fail_l = fresh_lbl(lbl);
                let done_l = fresh_lbl(lbl);
                writeln!(asm, "    pop  ax").unwrap();
                writeln!(asm, "    pop  dx").unwrap();
                writeln!(asm, "    or   ax, dx").unwrap();
                writeln!(asm, "    jnz  .L{fail_l}").unwrap();
                writeln!(asm, "    mov  ax, 1").unwrap();
                writeln!(asm, "    xor  dx, dx").unwrap();
                writeln!(asm, "    jmp  short .L{done_l}").unwrap();
                writeln!(asm, ".L{fail_l}:").unwrap();
                writeln!(asm, "    mov  ax, 0xFFFF").unwrap();
                writeln!(asm, "    mov  dx, 0xFFFF").unwrap();
                writeln!(asm, ".L{done_l}:").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::MemoryCopy => {
                // Stack: [..., dst: i32, src: i32, len: i32]
                if let Some(home) = reg_home {
                    emit_spill_reg_local(asm, home);
                }
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  cx").unwrap();
                writeln!(asm, "    pop  dx").unwrap();
                writeln!(asm, "    pop  si").unwrap();
                writeln!(asm, "    pop  ax").unwrap();
                writeln!(asm, "    or   dx, ax").unwrap();
                writeln!(asm, "    pop  bx").unwrap();
                writeln!(asm, "    pop  ax").unwrap();
                writeln!(asm, "    or   dx, ax").unwrap();
                let trap_l = fresh_lbl(lbl);
                let skip_l = fresh_lbl(lbl);
                let ok_l = fresh_lbl(lbl);
                writeln!(asm, "    jnz  .L{trap_l}").unwrap();
                writeln!(asm, "    jcxz .L{skip_l}").unwrap();
                writeln!(asm, "    mov  ax, cx").unwrap();
                writeln!(asm, "    dec  ax").unwrap();
                writeln!(asm, "    mov  dx, bx").unwrap();
                writeln!(asm, "    add  dx, ax").unwrap();
                writeln!(asm, "    jc   .L{trap_l}").unwrap();
                writeln!(asm, "    mov  dx, si").unwrap();
                writeln!(asm, "    add  dx, ax").unwrap();
                writeln!(asm, "    jnc  .L{ok_l}").unwrap();
                writeln!(asm, ".L{trap_l}:").unwrap();
                writeln!(asm, "    jmp  near __trap").unwrap();
                writeln!(asm, ".L{ok_l}:").unwrap();
                writeln!(asm, "    call __rt_memcopy").unwrap();
                writeln!(asm, ".L{skip_l}:").unwrap();
                if let Some(home) = reg_home {
                    emit_reload_reg_local(asm, home);
                }
            }
            Instr::MemoryFill => {
                // Stack: [..., dst: i32, val: i32, len: i32]
                if let Some(home) = reg_home {
                    emit_spill_reg_local(asm, home);
                }
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  cx").unwrap();
                writeln!(asm, "    pop  dx").unwrap();
                writeln!(asm, "    pop  ax").unwrap();
                writeln!(asm, "    pop  bx").unwrap();
                writeln!(asm, "    pop  di").unwrap();
                writeln!(asm, "    pop  si").unwrap();
                writeln!(asm, "    or   dx, si").unwrap();
                let trap_l = fresh_lbl(lbl);
                let skip_l = fresh_lbl(lbl);
                let ok_l = fresh_lbl(lbl);
                writeln!(asm, "    jnz  .L{trap_l}").unwrap();
                writeln!(asm, "    jcxz .L{skip_l}").unwrap();
                writeln!(asm, "    mov  dx, cx").unwrap();
                writeln!(asm, "    dec  dx").unwrap();
                writeln!(asm, "    add  dx, di").unwrap();
                writeln!(asm, "    jnc  .L{ok_l}").unwrap();
                writeln!(asm, ".L{trap_l}:").unwrap();
                writeln!(asm, "    jmp  near __trap").unwrap();
                writeln!(asm, ".L{ok_l}:").unwrap();
                writeln!(asm, "    call __rt_memfill").unwrap();
                writeln!(asm, ".L{skip_l}:").unwrap();
                if let Some(home) = reg_home {
                    emit_reload_reg_local(asm, home);
                }
            }

            // ---- Constants ----
            Instr::I32Const(v) => {
                let u = v as u32;
                let lo = (u & 0xFFFF) as u16;
                let hi = (u >> 16) as u16;
                emit_push_u16_const(asm, hi);
                if lo == hi {
                    writeln!(asm, "    push ax").unwrap();
                } else {
                    emit_push_u16_const(asm, lo);
                }
                val_stack.push(ValType::I32);
            }
            Instr::I64Const(v) => {
                let u = v as u64;
                let mut prev: Option<u16> = None;
                for shift in [48u32, 32, 16, 0] {
                    let w = ((u >> shift) & 0xFFFF) as u16;
                    if prev == Some(w) {
                        writeln!(asm, "    push ax").unwrap();
                    } else {
                        emit_push_u16_const(asm, w);
                        prev = Some(w);
                    }
                }
                val_stack.push(ValType::I64);
            }

            // ---- 32-bit Comparisons ----
            Instr::I32Eqz if next_branches => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  ax\n    pop  dx").unwrap();
                fused = Some(Cond::Eqz);
                val_stack.push(ValType::I32);
            }
            Instr::I32Eqz => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                let done_l = fresh_lbl(lbl);
                writeln!(asm, "    pop  ax").unwrap();
                writeln!(asm, "    pop  dx").unwrap();
                writeln!(asm, "    or   ax, dx").unwrap();
                writeln!(asm, "    mov  ax, 1").unwrap();
                writeln!(asm, "    jz   .L{done_l}").unwrap();
                writeln!(asm, "    xor  ax, ax").unwrap();
                writeln!(asm, ".L{done_l}:").unwrap();
                writeln!(asm, "    xor  dx, dx").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32Eq => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_cmp32_or_fuse(asm, Cmp32Kind::Eq, next_branches, &mut fused, lbl);
                val_stack.push(ValType::I32);
            }
            Instr::I32Ne => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_cmp32_or_fuse(asm, Cmp32Kind::Ne, next_branches, &mut fused, lbl);
                val_stack.push(ValType::I32);
            }
            Instr::I32LtS => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_cmp32_or_fuse(asm, Cmp32Kind::LtS, next_branches, &mut fused, lbl);
                val_stack.push(ValType::I32);
            }
            Instr::I32LtU => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_cmp32_or_fuse(asm, Cmp32Kind::LtU, next_branches, &mut fused, lbl);
                val_stack.push(ValType::I32);
            }
            Instr::I32GtS => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_cmp32_or_fuse(asm, Cmp32Kind::GtS, next_branches, &mut fused, lbl);
                val_stack.push(ValType::I32);
            }
            Instr::I32GtU => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_cmp32_or_fuse(asm, Cmp32Kind::GtU, next_branches, &mut fused, lbl);
                val_stack.push(ValType::I32);
            }
            Instr::I32LeS => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_cmp32_or_fuse(asm, Cmp32Kind::LeS, next_branches, &mut fused, lbl);
                val_stack.push(ValType::I32);
            }
            Instr::I32LeU => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_cmp32_or_fuse(asm, Cmp32Kind::LeU, next_branches, &mut fused, lbl);
                val_stack.push(ValType::I32);
            }
            Instr::I32GeS => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_cmp32_or_fuse(asm, Cmp32Kind::GeS, next_branches, &mut fused, lbl);
                val_stack.push(ValType::I32);
            }
            Instr::I32GeU => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                emit_cmp32_or_fuse(asm, Cmp32Kind::GeU, next_branches, &mut fused, lbl);
                val_stack.push(ValType::I32);
            }

            // ---- 64-bit Comparisons ----
            Instr::I64Eqz => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                let done_l = fresh_lbl(lbl);
                writeln!(asm, "    pop  ax").unwrap();
                writeln!(asm, "    pop  dx").unwrap();
                writeln!(asm, "    or   ax, dx").unwrap();
                writeln!(asm, "    pop  dx").unwrap();
                writeln!(asm, "    or   ax, dx").unwrap();
                writeln!(asm, "    pop  dx").unwrap();
                writeln!(asm, "    or   ax, dx").unwrap();
                writeln!(asm, "    mov  ax, 1").unwrap();
                writeln!(asm, "    jz   .L{done_l}").unwrap();
                writeln!(asm, "    xor  ax, ax").unwrap();
                writeln!(asm, ".L{done_l}:").unwrap();
                writeln!(asm, "    xor  dx, dx").unwrap();
                writeln!(asm, "    push dx").unwrap();
                writeln!(asm, "    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I64Eq => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_cmp64(asm, Cmp64Kind::Eq, lbl);
                val_stack.push(ValType::I32);
            }
            Instr::I64Ne => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_cmp64(asm, Cmp64Kind::Ne, lbl);
                val_stack.push(ValType::I32);
            }
            Instr::I64LtS => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_cmp64(asm, Cmp64Kind::LtS, lbl);
                val_stack.push(ValType::I32);
            }
            Instr::I64LtU => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_cmp64(asm, Cmp64Kind::LtU, lbl);
                val_stack.push(ValType::I32);
            }
            Instr::I64GtS => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_cmp64(asm, Cmp64Kind::GtS, lbl);
                val_stack.push(ValType::I32);
            }
            Instr::I64GtU => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_cmp64(asm, Cmp64Kind::GtU, lbl);
                val_stack.push(ValType::I32);
            }
            Instr::I64LeS => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_cmp64(asm, Cmp64Kind::LeS, lbl);
                val_stack.push(ValType::I32);
            }
            Instr::I64LeU => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_cmp64(asm, Cmp64Kind::LeU, lbl);
                val_stack.push(ValType::I32);
            }
            Instr::I64GeS => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_cmp64(asm, Cmp64Kind::GeS, lbl);
                val_stack.push(ValType::I32);
            }
            Instr::I64GeU => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_cmp64(asm, Cmp64Kind::GeU, lbl);
                val_stack.push(ValType::I32);
            }

            // ---- 32-bit Arithmetic & Bitwise ----
            Instr::I32Clz => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  ax\n    pop  dx\n    call __rt_clz32\n    push dx\n    push ax")
                    .unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32Ctz => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  ax\n    pop  dx\n    call __rt_ctz32\n    push dx\n    push ax")
                    .unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32Popcnt => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  ax\n    pop  dx\n    call __rt_popcnt32\n    push dx\n    push ax")
                    .unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32Add => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  bx\n    pop  cx\n    pop  ax\n    pop  dx\n    add  ax, bx\n    adc  dx, cx\n    push dx\n    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32Sub => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  bx\n    pop  cx\n    pop  ax\n    pop  dx\n    sub  ax, bx\n    sbb  dx, cx\n    push dx\n    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32Mul => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  bx\n    pop  cx\n    pop  ax\n    pop  dx\n    call __rt_mul32\n    push dx\n    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32DivS => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  bx\n    pop  cx\n    pop  ax\n    pop  dx\n    call __rt_sdiv32\n    push dx\n    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32DivU => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                if let Some(home) = reg_home {
                    emit_spill_reg_local(asm, home);
                }
                writeln!(asm, "    pop  bx\n    pop  cx\n    pop  ax\n    pop  dx\n    call __rt_udivrem32\n    push dx\n    push ax").unwrap();
                if let Some(home) = reg_home {
                    emit_reload_reg_local(asm, home);
                }
                val_stack.push(ValType::I32);
            }
            Instr::I32RemS => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  bx\n    pop  cx\n    pop  ax\n    pop  dx\n    call __rt_srem32\n    push dx\n    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32RemU => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                if let Some(home) = reg_home {
                    emit_spill_reg_local(asm, home);
                }
                writeln!(asm, "    pop  bx\n    pop  cx\n    pop  ax\n    pop  dx\n    call __rt_udivrem32\n    push di\n    push si").unwrap();
                if let Some(home) = reg_home {
                    emit_reload_reg_local(asm, home);
                }
                val_stack.push(ValType::I32);
            }
            Instr::I32And => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  bx\n    pop  cx\n    pop  ax\n    pop  dx\n    and  ax, bx\n    and  dx, cx\n    push dx\n    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32Or => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  bx\n    pop  cx\n    pop  ax\n    pop  dx\n    or   ax, bx\n    or   dx, cx\n    push dx\n    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32Xor => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  bx\n    pop  cx\n    pop  ax\n    pop  dx\n    xor  ax, bx\n    xor  dx, cx\n    push dx\n    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32Shl => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  cx\n    pop  bx\n    pop  ax\n    pop  dx\n    call __rt_shl32\n    push dx\n    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32ShrS => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  cx\n    pop  bx\n    pop  ax\n    pop  dx\n    call __rt_shrs32\n    push dx\n    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32ShrU => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  cx\n    pop  bx\n    pop  ax\n    pop  dx\n    call __rt_shru32\n    push dx\n    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32Rotl => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  cx\n    pop  bx\n    pop  ax\n    pop  dx\n    call __rt_rotl32\n    push dx\n    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32Rotr => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  cx\n    pop  bx\n    pop  ax\n    pop  dx\n    call __rt_rotr32\n    push dx\n    push ax").unwrap();
                val_stack.push(ValType::I32);
            }

            // ---- 64-bit Arithmetic & Bitwise ----
            Instr::I64Clz => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_pop_tmp64_a(asm);
                writeln!(asm, "    call __rt_clz64").unwrap();
                emit_push_tmp64_a(asm);
                val_stack.push(ValType::I64);
            }
            Instr::I64Ctz => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_pop_tmp64_a(asm);
                writeln!(asm, "    call __rt_ctz64").unwrap();
                emit_push_tmp64_a(asm);
                val_stack.push(ValType::I64);
            }
            Instr::I64Popcnt => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_pop_tmp64_a(asm);
                writeln!(asm, "    call __rt_popcnt64").unwrap();
                emit_push_tmp64_a(asm);
                val_stack.push(ValType::I64);
            }
            Instr::I64Add => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_pop_tmp64_b_a(asm);
                writeln!(asm, "    call __rt_add64").unwrap();
                emit_push_tmp64_a(asm);
                val_stack.push(ValType::I64);
            }
            Instr::I64Sub => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_pop_tmp64_b_a(asm);
                writeln!(asm, "    call __rt_sub64").unwrap();
                emit_push_tmp64_a(asm);
                val_stack.push(ValType::I64);
            }
            Instr::I64Mul => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_pop_tmp64_b_a(asm);
                writeln!(asm, "    call __rt_mul64").unwrap();
                emit_push_tmp64_a(asm);
                val_stack.push(ValType::I64);
            }
            Instr::I64DivS => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_pop_tmp64_b_a(asm);
                writeln!(asm, "    call __rt_sdiv64").unwrap();
                for k in [6usize, 4, 2, 0] {
                    writeln!(asm, "    push word [__tmp64_q+{k}]").unwrap();
                }
                val_stack.push(ValType::I64);
            }
            Instr::I64DivU => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_pop_tmp64_b_a(asm);
                writeln!(asm, "    call __rt_udivrem64").unwrap();
                for k in [6usize, 4, 2, 0] {
                    writeln!(asm, "    push word [__tmp64_q+{k}]").unwrap();
                }
                val_stack.push(ValType::I64);
            }
            Instr::I64RemS => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_pop_tmp64_b_a(asm);
                writeln!(asm, "    call __rt_sdivrem64").unwrap();
                for k in [6usize, 4, 2, 0] {
                    writeln!(asm, "    push word [__tmp64_r+{k}]").unwrap();
                }
                val_stack.push(ValType::I64);
            }
            Instr::I64RemU => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_pop_tmp64_b_a(asm);
                writeln!(asm, "    call __rt_udivrem64").unwrap();
                for k in [6usize, 4, 2, 0] {
                    writeln!(asm, "    push word [__tmp64_r+{k}]").unwrap();
                }
                val_stack.push(ValType::I64);
            }
            Instr::I64And => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_pop_tmp64_b_a(asm);
                writeln!(asm, "    call __rt_and64").unwrap();
                emit_push_tmp64_a(asm);
                val_stack.push(ValType::I64);
            }
            Instr::I64Or => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_pop_tmp64_b_a(asm);
                writeln!(asm, "    call __rt_or64").unwrap();
                emit_push_tmp64_a(asm);
                val_stack.push(ValType::I64);
            }
            Instr::I64Xor => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_pop_tmp64_b_a(asm);
                writeln!(asm, "    call __rt_xor64").unwrap();
                emit_push_tmp64_a(asm);
                val_stack.push(ValType::I64);
            }
            Instr::I64Shl => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_pop_tmp64_b_a(asm);
                writeln!(asm, "    mov  cl, [__tmp64_b+0]\n    call __rt_shl64").unwrap();
                emit_push_tmp64_a(asm);
                val_stack.push(ValType::I64);
            }
            Instr::I64ShrS => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_pop_tmp64_b_a(asm);
                writeln!(asm, "    mov  cl, [__tmp64_b+0]\n    call __rt_shrs64").unwrap();
                emit_push_tmp64_a(asm);
                val_stack.push(ValType::I64);
            }
            Instr::I64ShrU => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_pop_tmp64_b_a(asm);
                writeln!(asm, "    mov  cl, [__tmp64_b+0]\n    call __rt_shru64").unwrap();
                emit_push_tmp64_a(asm);
                val_stack.push(ValType::I64);
            }
            Instr::I64Rotl => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_pop_tmp64_b_a(asm);
                writeln!(asm, "    mov  cl, [__tmp64_b+0]\n    call __rt_rotl64").unwrap();
                emit_push_tmp64_a(asm);
                val_stack.push(ValType::I64);
            }
            Instr::I64Rotr => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                emit_pop_tmp64_b_a(asm);
                writeln!(asm, "    mov  cl, [__tmp64_b+0]\n    call __rt_rotr64").unwrap();
                emit_push_tmp64_a(asm);
                val_stack.push(ValType::I64);
            }

            // ---- Conversions & Sign Extensions ----
            Instr::I32WrapI64 => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                writeln!(asm, "    pop  ax\n    pop  dx\n    add  sp, 4\n    push dx\n    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I64ExtendI32S => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(
                    asm,
                    "    pop  cx\n    pop  ax\n    cwd\n    push dx\n    push dx\n    push ax\n    push cx"
                )
                .unwrap();
                val_stack.push(ValType::I64);
            }
            Instr::I64ExtendI32U => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  cx\n    pop  ax\n    xor  dx, dx\n    push dx\n    push dx\n    push ax\n    push cx").unwrap();
                val_stack.push(ValType::I64);
            }
            Instr::I32Extend8S => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  ax\n    pop  dx\n    cbw\n    cwd\n    push dx\n    push ax")
                    .unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I32Extend16S => {
                pop_ty(&mut val_stack, ValType::I32, func_idx)?;
                writeln!(asm, "    pop  ax\n    pop  dx\n    cwd\n    push dx\n    push ax").unwrap();
                val_stack.push(ValType::I32);
            }
            Instr::I64Extend8S => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                writeln!(asm, "    pop  ax\n    add  sp, 6\n    cbw\n    cwd\n    push dx\n    push dx\n    push dx\n    push ax").unwrap();
                val_stack.push(ValType::I64);
            }
            Instr::I64Extend16S => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                writeln!(asm, "    pop  ax\n    add  sp, 6\n    cwd\n    push dx\n    push dx\n    push dx\n    push ax").unwrap();
                val_stack.push(ValType::I64);
            }
            Instr::I64Extend32S => {
                pop_ty(&mut val_stack, ValType::I64, func_idx)?;
                writeln!(asm, "    pop  cx\n    pop  ax\n    add  sp, 4\n    cwd\n    push dx\n    push dx\n    push ax\n    push cx").unwrap();
                val_stack.push(ValType::I64);
            }

            // Structural instructions handled above
            Instr::Block(_) | Instr::Loop(_) | Instr::If(_) | Instr::Else | Instr::End => {
                unreachable!()
            }
        }
    }

    writeln!(asm, ".L{epilogue_lbl}:").unwrap();
    match ret_ty {
        None => {}
        Some(ValType::I32) => {
            writeln!(asm, "    pop  ax").unwrap();
            writeln!(asm, "    pop  dx").unwrap();
        }
        Some(ValType::I64) => {
            emit_pop_tmp64_a(asm);
        }
    }
    if saves_si_di {
        writeln!(asm, "    mov  si, [{}]\n    mov  di, [{}]", fmt_bp(saved_si), fmt_bp(saved_di)).unwrap();
    }
    writeln!(asm, "    mov  sp, bp").unwrap();
    writeln!(asm, "    pop  bp").unwrap();
    if far_code {
        writeln!(asm, "    retf\n").unwrap();
    } else {
        writeln!(asm, "    ret\n").unwrap();
    }

    Ok(())
}

/// Picks the `i32` local to keep in `DI:SI`: the most used one, counting a use
/// inside `n` nested loops as `8^n` uses, if that pays for saving the registers.
fn pick_register_local(instrs: &[Instr], locals: &[LocalSlot]) -> Option<usize> {
    let mut weight = vec![0u64; locals.len()];
    let mut is_loop = Vec::new();
    let mut depth = 0u32;
    for instr in instrs {
        match *instr {
            Instr::Loop(_) => {
                is_loop.push(true);
                depth += 1;
            }
            Instr::Block(_) | Instr::If(_) => is_loop.push(false),
            Instr::End => {
                if is_loop.pop() == Some(true) {
                    depth -= 1;
                }
            }
            Instr::LocalGet(idx) | Instr::LocalSet(idx) | Instr::LocalTee(idx) => {
                if let Some(w) = weight.get_mut(idx as usize) {
                    *w += 8u64.pow(depth.min(6));
                }
            }
            _ => {}
        }
    }
    (0..locals.len())
        .filter(|&k| locals[k].ty == ValType::I32)
        .max_by_key(|&k| weight[k])
        .filter(|&k| weight[k] >= 8)
}

/// Stores the register-held local to its frame slot before code that uses SI/DI.
fn emit_spill_reg_local(asm: &mut String, home: i32) {
    writeln!(asm, "    mov  [{}], si\n    mov  [{}], di", fmt_bp(home), fmt_bp(home + 2)).unwrap();
}

fn emit_reload_reg_local(asm: &mut String, home: i32) {
    writeln!(asm, "    mov  si, [{}]\n    mov  di, [{}]", fmt_bp(home), fmt_bp(home + 2)).unwrap();
}

fn emit_push_u16_const(asm: &mut String, val: u16) {
    if val == 0 {
        writeln!(asm, "    xor  ax, ax").unwrap();
    } else {
        writeln!(asm, "    mov  ax, 0x{val:04X}").unwrap();
    }
    writeln!(asm, "    push ax").unwrap();
}

fn fresh_lbl(lbl: &mut u32) -> u32 {
    let out = *lbl;
    *lbl += 1;
    out
}

fn target_frame(ctrl: &[CtrlFrame], depth: u32, func_idx: u32) -> Result<&CtrlFrame, String> {
    let idx = ctrl
        .len()
        .checked_sub(1 + depth as usize)
        .ok_or_else(|| format!("branch depth {depth} out of range in func #{func_idx}"))?;
    Ok(&ctrl[idx])
}

/// Drops `(cur_words - base_words - keep_words)` words beneath the top `keep_words`
/// words on the 8086 stack so `SP` lands at the target block's expected stack height.
fn emit_stack_unwind(asm: &mut String, cur_words: usize, base_words: usize, keep_words: usize) {
    let drop_words = cur_words.saturating_sub(base_words + keep_words);
    if drop_words == 0 {
        return;
    }
    if keep_words == 0 {
        writeln!(asm, "    add  sp, {}", drop_words * 2).unwrap();
    } else if keep_words == 2 {
        writeln!(asm, "    pop  ax").unwrap();
        writeln!(asm, "    pop  dx").unwrap();
        writeln!(asm, "    add  sp, {}", drop_words * 2).unwrap();
        writeln!(asm, "    push dx").unwrap();
        writeln!(asm, "    push ax").unwrap();
    } else if keep_words == 4 {
        emit_pop_tmp64_a(asm);
        writeln!(asm, "    add  sp, {}", drop_words * 2).unwrap();
        emit_push_tmp64_a(asm);
    }
}

fn emit_push_retval(asm: &mut String, rty: ValType) {
    match rty {
        ValType::I32 => {
            writeln!(asm, "    push dx").unwrap();
            writeln!(asm, "    push ax").unwrap();
        }
        ValType::I64 => {
            emit_push_tmp64_a(asm);
        }
    }
}
