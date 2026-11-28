//! Peephole pass over generated function bodies.
//!
//! The code generator keeps the WebAssembly operand stack on the 8086 stack,
//! which produces long `push`/`pop` chains. On the 8086 a `push`+`pop` pair
//! costs ~27 clocks against 2 for `mov reg, reg`, so these rewrites matter:
//!
//! * `push A` / `pop A` is deleted.
//! * `push A` / `pop B` becomes `mov B, A` (unless both are memory).
//! * `push A` / I1..In / `pop B` becomes `mov B, A` / I1..In when every Ik is
//!   a plain register/memory ALU instruction that neither reads nor writes B.
//!
//! Labels, branches, calls and anything else touching SP end a window.
//!
//! Later rules fold constants into immediates, inline constant shifts, drop
//! dead register loads, and update locals in place. Disable it with
//! `Options::peephole = false` (`--no-peephole`) when bisecting a miscompile.

const MAX_WINDOW: usize = 6;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Reg16,
    Mem,
    Other,
}

fn kind(op: &str) -> Kind {
    match op {
        "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" => Kind::Reg16,
        _ if op.contains('[') && !op.contains("sp") => Kind::Mem,
        _ => Kind::Other,
    }
}

/// Register names (any width) whose value an operand reads, including
/// address registers inside `[...]`.
fn regs_in(op: &str) -> Vec<&'static str> {
    const ALL: [&str; 20] = [
        "ax", "al", "ah", "bx", "bl", "bh", "cx", "cl", "ch", "dx", "dl", "dh", "si", "di", "bp", "sp", "es",
        "ds", "ss", "cs",
    ];
    let mut out = Vec::new();
    for tok in op.split(|c: char| !c.is_ascii_alphanumeric()) {
        if let Some(r) = ALL.iter().find(|r| **r == tok) {
            out.push(*r);
        }
    }
    out
}

fn family(r: &str) -> &str {
    match r {
        "al" | "ah" | "ax" => "ax",
        "bl" | "bh" | "bx" => "bx",
        "cl" | "ch" | "cx" => "cx",
        "dl" | "dh" | "dx" => "dx",
        other => other,
    }
}

fn mentions_reg(op: &str, reg16: &str) -> bool {
    regs_in(op).iter().any(|r| family(r) == reg16)
}

/// `[bp+N]` / `[bp-N]` offset, for non-overlap checks between stack slots.
fn bp_offset(op: &str) -> Option<i32> {
    let inner = op.trim_start_matches("word").trim();
    let inner = inner.strip_prefix("[bp")?.strip_suffix(']')?;
    if inner.is_empty() {
        return Some(0);
    }
    let (sign, num) = inner.split_at(1);
    let n: i32 = num.parse().ok()?;
    match sign {
        "+" => Some(n),
        "-" => Some(-n),
        _ => None,
    }
}

fn mem_disjoint(a: &str, b: &str) -> bool {
    match (bp_offset(a), bp_offset(b)) {
        (Some(x), Some(y)) => (x - y).abs() >= 2,
        _ => false,
    }
}

struct Line<'a> {
    op: &'a str,
    args: Vec<&'a str>,
}

fn parse(line: &str) -> Option<Line<'_>> {
    let code = line.split(';').next().unwrap_or("").trim();
    if code.is_empty() || code.ends_with(':') || code.starts_with('.') {
        return None;
    }
    let (op, rest) = code.split_once(char::is_whitespace).unwrap_or((code, ""));
    let args = if rest.trim().is_empty() { Vec::new() } else { rest.split(',').map(str::trim).collect() };
    Some(Line { op, args })
}

/// A straight-line instruction that only touches its operands (and flags).
/// Returns `(destination, sources)`.
fn simple<'a>(l: &Line<'a>) -> Option<(&'a str, Vec<&'a str>)> {
    if l.args.iter().any(|a| mentions_reg(a, "sp")) {
        return None;
    }
    match (l.op, l.args.as_slice()) {
        ("mov", [d, s]) => Some((d, vec![*s, *d])),
        ("add" | "adc" | "sub" | "sbb" | "and" | "or" | "xor", [d, s]) => Some((d, vec![*d, *s])),
        ("cmp" | "test", [d, s]) => Some(("", vec![*d, *s])),
        ("inc" | "dec" | "neg" | "not", [d]) => Some((d, vec![*d])),
        _ => None,
    }
}

fn mov_text(dst: &str, src: &str) -> String {
    let src = src.trim_start_matches("word").trim();
    let dst = if kind(dst) == Kind::Mem && !dst.starts_with("word") {
        format!("word {dst}")
    } else {
        dst.to_string()
    };
    format!("    mov  {dst}, {src}")
}

/// Can `mov B, A` be hoisted above instruction `l`?
fn hoistable(l: &Line, b: &str) -> bool {
    let Some((dst, srcs)) = simple(l) else { return false };
    let b_kind = kind(b);
    for op in srcs.iter().chain(std::iter::once(&dst)) {
        if op.is_empty() {
            continue;
        }
        match b_kind {
            Kind::Reg16 => {
                if mentions_reg(op, b) {
                    return false;
                }
            }
            Kind::Mem => {
                if kind(op) == Kind::Mem && !mem_disjoint(op, b) {
                    return false;
                }
                if op == &dst && kind(dst) != Kind::Mem {
                    let written = regs_in(dst);
                    if regs_in(b).iter().any(|r| written.iter().any(|w| family(w) == family(r))) {
                        return false;
                    }
                }
            }
            Kind::Other => return false,
        }
    }
    true
}

fn pass(lines: &mut Vec<String>) -> bool {
    let mut changed = false;
    let mut i = 0;
    while i < lines.len() {
        let Some(push) = parse(&lines[i]) else {
            i += 1;
            continue;
        };
        if push.op != "push" || push.args.len() != 1 || kind(push.args[0]) == Kind::Other {
            i += 1;
            continue;
        }
        let a = push.args[0].to_string();
        let mut j = i + 1;
        let mut found = None;
        while j < lines.len() && j - i <= MAX_WINDOW + 1 {
            let Some(l) = parse(&lines[j]) else { break };
            if l.op == "pop" && l.args.len() == 1 {
                found = Some(l.args[0].to_string());
                break;
            }
            j += 1;
        }
        let Some(b) = found else {
            i += 1;
            continue;
        };
        let b_kind = kind(&b);
        if b_kind == Kind::Other || (b_kind == Kind::Mem && kind(&a) == Kind::Mem) {
            i += 1;
            continue;
        }
        let between_ok = (i + 1..j).all(|k| parse(&lines[k]).is_some_and(|l| hoistable(&l, &b)));
        if !between_ok {
            i += 1;
            continue;
        }
        let same = a.trim_start_matches("word").trim() == b.trim_start_matches("word").trim();
        lines.remove(j);
        if same {
            lines.remove(i);
        } else {
            let src = if kind(&a) == Kind::Reg16 && i > 0 { known_imm(&lines[i - 1], &a) } else { None };
            lines[i] = mov_text(&b, src.as_deref().unwrap_or(&a));
        }
        changed = true;
    }
    changed
}

/// If `line` is `mov reg, imm` or `xor reg, reg`, the immediate it loads.
fn known_imm(line: &str, reg: &str) -> Option<String> {
    let l = parse(line)?;
    match (l.op, l.args.as_slice()) {
        ("mov", [d, s]) if *d == reg && is_imm(s) => Some(s.to_string()),
        ("xor", [d, s]) if *d == reg && *s == reg => Some("0".into()),
        _ => None,
    }
}

fn is_imm(op: &str) -> bool {
    op.starts_with("0x") || op.parse::<i64>().is_ok()
}

fn reads_flags(op: &str) -> bool {
    (op.starts_with('j') && op != "jmp")
        || matches!(op, "adc" | "sbb" | "rcl" | "rcr" | "pushf" | "loope" | "loopne")
}

fn writes_flags(op: &str) -> bool {
    matches!(
        op,
        "add" | "sub" | "and" | "or" | "xor" | "cmp" | "test" | "inc" | "dec" | "neg" | "shl" | "shr" | "sar"
    )
}

type Labels = std::collections::HashMap<String, usize>;

fn label_map(lines: &[String]) -> Labels {
    let mut map = Labels::new();
    for (i, line) in lines.iter().enumerate() {
        let code = line.split(';').next().unwrap_or("").trim();
        if let Some(name) = code.strip_suffix(':') {
            map.insert(name.to_string(), i);
        }
    }
    map
}

/// Whether `reg` (a 16-bit register) is dead at line `from` on every path:
/// overwritten before any read, following branches to their targets.
fn dead_at(lines: &[String], labels: &Labels, from: usize, reg: &str) -> bool {
    let mut visited = std::collections::HashSet::new();
    dead_from(lines, labels, from, reg, &mut visited)
}

fn dead_from(
    lines: &[String],
    labels: &Labels,
    from: usize,
    reg: &str,
    visited: &mut std::collections::HashSet<usize>,
) -> bool {
    if !visited.insert(from) {
        return true;
    }
    if visited.len() > 64 {
        return false;
    }
    let follow = |target: &str, visited: &mut std::collections::HashSet<usize>| -> bool {
        let target = target.trim_start_matches("short").trim_start_matches("near").trim();
        if target == "__trap" {
            return true;
        }
        match labels.get(target) {
            Some(&at) => dead_from(lines, labels, at + 1, reg, visited),
            None => false,
        }
    };
    for (k, line) in lines.iter().enumerate().skip(from) {
        let code = line.split(';').next().unwrap_or("").trim();
        if code.is_empty() || code.ends_with(':') {
            if code.ends_with(':') && k != from && !visited.insert(k + 1) {
                return true;
            }
            continue;
        }
        let Some(n) = parse(line) else { return false };
        let overwrites = match (n.op, n.args.as_slice()) {
            ("pop", [d]) => *d == reg,
            ("mov", [d, s]) => *d == reg && !mentions_reg(s, reg),
            ("xor", [d, s]) => *d == reg && *s == reg,
            _ => false,
        };
        if overwrites {
            return true;
        }
        if n.args.iter().any(|a| mentions_reg(a, reg)) {
            return false;
        }
        match n.op {
            "jmp" => return n.args.len() == 1 && follow(n.args[0], visited),
            "ret" | "retf" => return !matches!(reg, "ax" | "dx"),
            "call" => {
                // Non-runtime WASM/import calls pass all arguments on the stack and never read
                // AX/BX/CX/DX (any register inside `[__table_funcs+bx]` was already caught above).
                let is_rt = n.args.iter().any(|a| a.contains("_rt_"));
                return !is_rt && matches!(reg, "ax" | "bx" | "cx" | "dx");
            }
            "jcxz" | "loop" if reg == "cx" => return false,
            op if op.starts_with('j') || op == "loop" => {
                if n.args.len() != 1 || !follow(n.args[0], visited) {
                    return false;
                }
            }
            "push" | "pop" => {}
            _ if simple(&n).is_some() => {}
            _ => return false,
        }
    }
    false
}

/// Deletes `mov reg, x` / `xor reg, reg` and pure ALU writes to a 16-bit register
/// whose result (and flags, if modified) are never observed.
fn dead_stores(lines: &mut Vec<String>) -> bool {
    let mut changed = false;
    let mut labels = label_map(lines);
    let mut i = 0;
    while i < lines.len() {
        let Some(parsed) = parse(&lines[i]) else {
            i += 1;
            continue;
        };
        let (reg, touches_flags) = match (parsed.op, parsed.args.as_slice()) {
            ("mov", [d, _]) if kind(d) == Kind::Reg16 && *d != "bp" => (d.to_string(), false),
            ("add" | "adc" | "sub" | "sbb" | "and" | "or" | "xor", [d, _])
                if kind(d) == Kind::Reg16 && *d != "bp" =>
            {
                (d.to_string(), true)
            }
            ("inc" | "dec" | "neg" | "not", [d]) if kind(d) == Kind::Reg16 && *d != "bp" => {
                (d.to_string(), parsed.op != "not")
            }
            _ => {
                i += 1;
                continue;
            }
        };
        if dead_at(lines, &labels, i + 1, &reg) && (!touches_flags || flags_unobserved(lines, i + 1)) {
            lines.remove(i);
            labels = label_map(lines);
            changed = true;
        } else {
            i += 1;
        }
    }
    changed
}

/// Replaces register source operands that hold a known constant with the
/// immediate itself (`mov bx, 0x50` / `add ax, bx` -> `add ax, 0x50`), and drops
/// redundant reloads of the same constant into a register.
fn const_operands(lines: &mut Vec<String>) -> bool {
    const REGS: [&str; 6] = ["ax", "bx", "cx", "dx", "si", "di"];
    let mut known: [Option<String>; 6] = Default::default();
    let slot = |r: &str| REGS.iter().position(|x| *x == r);
    let mut changed = false;
    let mut i = 0;
    while i < lines.len() {
        let code = lines[i].split(';').next().unwrap_or("").trim().to_string();
        if code.is_empty() {
            i += 1;
            continue;
        }
        let Some(n) = parse(&lines[i]) else {
            known = Default::default();
            i += 1;
            continue;
        };
        let op = n.op.to_string();
        let args: Vec<String> = n.args.iter().map(|a| a.to_string()).collect();

        // Drop redundant `mov r, K` or `xor r, r` when `r` already holds `K` (or 0).
        let redundant = match (op.as_str(), args.as_slice()) {
            ("mov", [d, s]) if is_imm(s) => slot(d).is_some_and(|k| {
                known[k].as_deref().and_then(parse_imm).zip(parse_imm(s)).is_some_and(|(a, b)| a == b)
            }),
            ("xor", [d, s]) if d == s => {
                slot(d).is_some_and(|k| known[k].as_deref().and_then(parse_imm) == Some(0))
                    && flags_unobserved(lines, i + 1)
            }
            _ => false,
        };
        if redundant {
            lines.remove(i);
            changed = true;
            continue;
        }

        let is_simple = simple(&n).is_some();
        let mut new_line = None;
        if is_simple && args.len() == 2 && args[0] != args[1] && op != "test" {
            if let Some(imm) = slot(&args[1]).and_then(|k| known[k].clone()) {
                let dst = &args[0];
                if !matches!(dst.as_str(), "es" | "ds" | "ss" | "cs")
                    && !regs_in(dst).iter().any(|r| r.ends_with('l') || r.ends_with('h'))
                {
                    let dst = if kind(dst) == Kind::Mem && !dst.starts_with("word") {
                        format!("word {dst}")
                    } else {
                        dst.clone()
                    };
                    new_line = Some(format!("    {op:<4} {dst}, {imm}"));
                }
            }
        }
        if let Some(l) = new_line {
            lines[i] = l;
            changed = true;
        }
        // Update what each register is known to hold.
        match (op.as_str(), args.as_slice()) {
            ("mov", [d, s]) if slot(d).is_some() && is_imm(s) => known[slot(d).unwrap()] = Some(s.clone()),
            ("xor", [d, s]) if d == s && slot(d).is_some() => known[slot(d).unwrap()] = Some("0".into()),
            ("push" | "cmp" | "test", _) => {}
            ("pop", [d]) => {
                if let Some(k) = slot(d) {
                    known[k] = None;
                }
            }
            _ if is_simple || op.starts_with('j') && op != "jmp" => {
                if let Some(d) = args.first() {
                    for r in regs_in(d) {
                        if kind(d) != Kind::Mem {
                            if let Some(k) = slot(family(r)) {
                                known[k] = None;
                            }
                        }
                    }
                }
            }
            _ => known = Default::default(),
        }
        i += 1;
    }
    changed
}

/// `mov dx, [M+2]` / `mov ax, [M]` / `add ax, i` / `adc dx, j` / `mov [M+2], dx` /
/// `mov [M], ax` with AX and DX dead afterwards -> `add word [M], i` / `adc word [M+2], j`.
fn update_in_place(lines: &mut Vec<String>) -> bool {
    let mut changed = false;
    let mut labels = label_map(lines);
    let mut i = 0;
    while i + 6 <= lines.len() {
        let w: Vec<Option<Line>> = lines[i..i + 6].iter().map(|l| parse(l)).collect();
        let m = (|| {
            let [Some(l0), Some(l1), Some(l2), Some(l3), Some(l4), Some(l5)] = w.as_slice() else {
                return None;
            };
            let (hi_m, lo_m) = match (l0.op, l0.args.as_slice(), l1.op, l1.args.as_slice()) {
                ("mov", ["dx", hm], "mov", ["ax", lm]) if kind(hm) == Kind::Mem && kind(lm) == Kind::Mem => {
                    (*hm, *lm)
                }
                _ => return None,
            };
            let (op_lo, imm_lo, op_hi, imm_hi) = match (l2.op, l2.args.as_slice(), l3.op, l3.args.as_slice())
            {
                (o2 @ ("add" | "sub"), ["ax", a], o3 @ ("adc" | "sbb"), ["dx", b])
                    if is_imm(a) && is_imm(b) =>
                {
                    (o2, *a, o3, *b)
                }
                (o2 @ ("and" | "or" | "xor"), ["ax", a], o3, ["dx", b])
                    if o3 == o2 && is_imm(a) && is_imm(b) =>
                {
                    (o2, *a, o3, *b)
                }
                _ => return None,
            };
            let strip = |s: &str| s.trim_start_matches("word").trim().to_string();
            match (l4.op, l4.args.as_slice(), l5.op, l5.args.as_slice()) {
                ("mov", [h, "dx"], "mov", [l, "ax"])
                    if strip(h) == strip(hi_m) && strip(l) == strip(lo_m) => {}
                _ => return None,
            }
            Some((
                strip(lo_m),
                strip(hi_m),
                op_lo.to_string(),
                imm_lo.to_string(),
                op_hi.to_string(),
                imm_hi.to_string(),
            ))
        })();
        let Some((lo_m, hi_m, op_lo, imm_lo, op_hi, imm_hi)) = m else {
            i += 1;
            continue;
        };
        if !(dead_at(lines, &labels, i + 6, "ax")
            && dead_at(lines, &labels, i + 6, "dx")
            && flags_unobserved(lines, i + 6))
        {
            i += 1;
            continue;
        }
        let mut rep = vec![format!("    {op_lo:<4} word {lo_m}, {imm_lo}")];
        // `and/or/xor` with an identity immediate on the high word is a no-op.
        let hi_noop = matches!((op_hi.as_str(), imm_hi.as_str()), ("or" | "xor", "0") | ("and", "0xFFFF"));
        if !hi_noop || op_hi == "adc" || op_hi == "sbb" {
            rep.push(format!("    {op_hi:<4} word {hi_m}, {imm_hi}"));
        }
        lines.splice(i..i + 6, rep);
        labels = label_map(lines);
        changed = true;
        i += 1;
    }
    changed
}

/// True when the flags as they stand before line `from` are overwritten before
/// anything (including a label or branch) can observe them.
fn flags_unobserved(lines: &[String], from: usize) -> bool {
    for line in &lines[from..] {
        let Some(n) = parse(line) else { return false };
        if reads_flags(n.op) {
            return false;
        }
        if writes_flags(n.op) || matches!(n.op, "ret" | "retf") {
            return true;
        }
        if n.op == "call" && !n.args.iter().any(|a| a.contains("_rt_")) {
            return true;
        }
        if simple(&n).is_none() && !matches!(n.op, "push" | "pop") {
            return false;
        }
    }
    false
}

/// `push [M+2]` / `push [M]` / ...DX:AX... / `mov cx, dx` / `mov bx, ax` / `pop ax` /
/// `pop dx` / `op ax, bx` / `opc dx, cx` -> ...DX:AX... / `op ax, [M]` / `opc dx, [M+2]`
/// for commutative `op` (add/and/or/xor), when BX and CX are dead afterwards.
fn fold_commutative(lines: &mut Vec<String>) -> bool {
    let mut changed = false;
    let mut labels = label_map(lines);
    let mut j = 0;
    while j + 6 <= lines.len() {
        let w: Vec<Option<Line>> = lines[j..j + 6].iter().map(|l| parse(l)).collect();
        let ops = (|| {
            let [Some(a), Some(b), Some(c), Some(d), Some(e), Some(f)] = w.as_slice() else { return None };
            let pat = (
                a.op,
                a.args.as_slice(),
                b.op,
                b.args.as_slice(),
                c.op,
                c.args.as_slice(),
                d.op,
                d.args.as_slice(),
            );
            if pat
                != (
                    "mov",
                    &["cx", "dx"][..],
                    "mov",
                    &["bx", "ax"][..],
                    "pop",
                    &["ax"][..],
                    "pop",
                    &["dx"][..],
                )
            {
                return None;
            }
            match (e.op, e.args.as_slice(), f.op, f.args.as_slice()) {
                ("add", ["ax", "bx"], "adc", ["dx", "cx"]) => Some(("add", "adc")),
                (o @ ("and" | "or" | "xor"), ["ax", "bx"], o2, ["dx", "cx"]) if o == o2 => Some((o, o2)),
                _ => None,
            }
        })();
        let Some((op_lo, op_hi)) = ops else {
            j += 1;
            continue;
        };
        // Find the two pushes that `pop ax` / `pop dx` take back.
        let mut p = j;
        let mut ok = false;
        while p >= 2 {
            p -= 1;
            let Some(l) = parse(&lines[p]) else { break };
            if l.op == "push" {
                ok = p >= 1;
                break;
            }
            let Some((dst, _)) = simple(&l) else { break };
            if regs_in(dst).contains(&"bp") && kind(dst) != Kind::Mem {
                break;
            }
        }
        if !ok {
            j += 1;
            continue;
        }
        let (lo, hi) = match (parse(&lines[p]), parse(&lines[p - 1])) {
            (Some(Line { op: "push", args: a }), Some(Line { op: "push", args: b }))
                if a.len() == 1 && b.len() == 1 && bp_offset(a[0]).is_some() && bp_offset(b[0]).is_some() =>
            {
                (
                    a[0].trim_start_matches("word").trim().to_string(),
                    b[0].trim_start_matches("word").trim().to_string(),
                )
            }
            _ => {
                j += 1;
                continue;
            }
        };
        let clobbered = (p + 1..j).any(|k| {
            parse(&lines[k])
                .and_then(|l| simple(&l).map(|(d, _)| d.to_string()))
                .is_some_and(|d| kind(&d) == Kind::Mem && (!mem_disjoint(&d, &lo) || !mem_disjoint(&d, &hi)))
        });
        if clobbered || !dead_at(lines, &labels, j + 6, "bx") || !dead_at(lines, &labels, j + 6, "cx") {
            j += 1;
            continue;
        }
        lines.splice(j..j + 6, [format!("    {op_lo:<4} ax, {lo}"), format!("    {op_hi:<4} dx, {hi}")]);
        lines.remove(p);
        lines.remove(p - 1);
        labels = label_map(lines);
        changed = true;
        j = p.saturating_sub(1);
    }
    changed
}

/// Shorter encodings with identical results and flags, plus dead-CF branch cleanup after `test`.
fn idioms(lines: &mut Vec<String>) -> bool {
    let mut changed = false;
    let mut i = 0;
    while i < lines.len() {
        if let Some(Line { op: "test", ref args }) = parse(&lines[i]) {
            if args.len() == 2 && args[0] == args[1] && kind(args[0]) == Kind::Reg16 {
                // `test reg, reg` always clears CF=0: an immediately following `jb` (CF=1)
                // can never trigger, and neither can a `jb` right after a single `ja`.
                if let Some(Line { op: "jb", .. }) = lines.get(i + 1).and_then(|l| parse(l)) {
                    lines.remove(i + 1);
                    changed = true;
                    continue;
                }
                if matches!(lines.get(i + 1).and_then(|l| parse(l)), Some(Line { op: "ja", .. }))
                    && matches!(lines.get(i + 2).and_then(|l| parse(l)), Some(Line { op: "jb", .. }))
                {
                    lines.remove(i + 2);
                    changed = true;
                    continue;
                }
            }
        }
        if let Some(Line { op: "add" | "sub" | "or" | "xor", ref args }) = parse(&lines[i]) {
            if args.len() == 2
                && kind(args[0]) == Kind::Reg16
                && args[0] != "bp"
                && parse_imm(args[1]) == Some(0)
                && flags_unobserved(lines, i + 1)
            {
                lines.remove(i);
                changed = true;
                continue;
            }
        }
        let rep = match parse(&lines[i]) {
            Some(Line { op: "and", args })
                if args.len() == 2 && kind(args[0]) == Kind::Reg16 && args[1] == "0" =>
            {
                Some(format!("    xor  {0}, {0}", args[0]))
            }
            Some(Line { op: "cmp", args })
                if args.len() == 2 && kind(args[0]) == Kind::Reg16 && args[1] == "0" =>
            {
                Some(format!("    test {0}, {0}", args[0]))
            }
            Some(Line { op: "mov", args })
                if args.len() == 2
                    && kind(args[0]) == Kind::Reg16
                    && args[1] == "0"
                    && flags_unobserved(lines, i + 1) =>
            {
                Some(format!("    xor  {0}, {0}", args[0]))
            }
            Some(Line { op: "add", args })
                if args.len() == 2
                    && kind(args[0]) == Kind::Reg16
                    && args[0] != "bp"
                    && parse_imm(args[1]) == Some(1)
                    && flags_unobserved(lines, i + 1) =>
            {
                Some(format!("    inc  {}", args[0]))
            }
            Some(Line { op: "sub", args })
                if args.len() == 2
                    && kind(args[0]) == Kind::Reg16
                    && args[0] != "bp"
                    && parse_imm(args[1]) == Some(1)
                    && flags_unobserved(lines, i + 1) =>
            {
                Some(format!("    dec  {}", args[0]))
            }
            _ => None,
        };
        if let Some(r) = rep {
            lines[i] = r;
            changed = true;
        }
        i += 1;
    }
    changed
}

/// Inline expansion of a 32-bit shift of DX:AX by a constant (clobbers BX, CL).
fn const_shift(func: &str, k: u32) -> Option<Vec<String>> {
    let k = k & 31;
    let mut v: Vec<String> = Vec::new();
    let by = |reg: &str, op: &str, n: u32, v: &mut Vec<String>| match n {
        0 => {}
        1 => v.push(format!("    {op}  {reg}, 1")),
        _ => {
            v.push(format!("    mov  cl, {n}"));
            v.push(format!("    {op}  {reg}, cl"));
        }
    };
    match (func, k) {
        (_, 0) => {}
        ("__rt_shl32", 1) => v.extend(["    shl  ax, 1".into(), "    rcl  dx, 1".into()]),
        ("__rt_shru32", 1) => v.extend(["    shr  dx, 1".into(), "    rcr  ax, 1".into()]),
        ("__rt_shrs32", 1) => v.extend(["    sar  dx, 1".into(), "    rcr  ax, 1".into()]),
        ("__rt_shl32", 8) => v.extend(
            ["    mov  dh, dl", "    mov  dl, ah", "    mov  ah, al", "    xor  al, al"].map(String::from),
        ),
        ("__rt_shru32", 8) => v.extend(
            ["    mov  al, ah", "    mov  ah, dl", "    mov  dl, dh", "    xor  dh, dh"].map(String::from),
        ),
        ("__rt_shl32", 16) => v.extend(["    mov  dx, ax".into(), "    xor  ax, ax".into()]),
        ("__rt_shru32", 16) => v.extend(["    mov  ax, dx".into(), "    xor  dx, dx".into()]),
        ("__rt_shl32", 17..) => {
            v.extend(["    mov  dx, ax".into(), "    xor  ax, ax".into()]);
            by("dx", "shl", k - 16, &mut v);
        }
        ("__rt_shru32", 17..) => {
            v.extend(["    mov  ax, dx".into(), "    xor  dx, dx".into()]);
            by("ax", "shr", k - 16, &mut v);
        }
        ("__rt_shrs32", 16..) => {
            v.push("    mov  ax, dx".into());
            by("ax", "sar", k - 16, &mut v);
            by("dx", "sar", 15, &mut v);
        }
        // Keep mid-range shifts (2..15 except 8) as compact `call __rt_sh*32` (~3-4 B vs ~16 B inline).
        _ => return None,
    }
    Some(v)
}

fn parse_imm(op: &str) -> Option<u32> {
    match op.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => op.parse().ok(),
    }
}

/// Replaces `call __rt_sh*32` with an inline sequence when CX holds a known constant.
fn inline_shifts(lines: &mut Vec<String>) -> bool {
    let mut changed = false;
    let mut i = 0;
    while i < lines.len() {
        let func = match parse(&lines[i]) {
            Some(Line { op: "call", ref args })
                if matches!(args.as_slice(), ["__rt_shl32" | "__rt_shru32" | "__rt_shrs32"]) =>
            {
                args[0].to_string()
            }
            _ => {
                i += 1;
                continue;
            }
        };
        // The shift helpers clobber CL, so CX is dead after the call and the
        // `mov cx, K` feeding it can go once nothing in between reads CX.
        let mut found = None;
        for k in (0..i).rev() {
            let Some(l) = parse(&lines[k]) else { break };
            if let ("mov", [d, s]) = (l.op, l.args.as_slice()) {
                if *d == "cx" {
                    found = parse_imm(s).map(|v| (k, v));
                    break;
                }
            }
            if simple(&l).is_none() && !matches!(l.op, "push" | "pop") {
                break;
            }
            if l.args.iter().any(|a| mentions_reg(a, "cx")) {
                break;
            }
        }
        match found.and_then(|(k, v)| const_shift(&func, v).map(|seq| (k, seq))) {
            Some((k, seq)) => {
                let n = seq.len();
                lines.splice(i..=i, seq);
                lines.remove(k);
                i = (i + n).saturating_sub(1);
                changed = true;
            }
            None => i += 1,
        }
    }
    changed
}

pub fn optimize(asm: &str) -> String {
    let mut lines: Vec<String> = asm.lines().map(str::to_string).collect();
    loop {
        let changed = [
            pass(&mut lines),
            inline_shifts(&mut lines),
            const_operands(&mut lines),
            dead_stores(&mut lines),
            update_in_place(&mut lines),
            fold_commutative(&mut lines),
            idioms(&mut lines),
        ];
        if !changed.contains(&true) {
            break;
        }
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::optimize;

    fn norm(s: &str) -> Vec<String> {
        s.lines()
            .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|l| !l.is_empty())
            .collect()
    }

    #[test]
    fn folds_operand_stack_traffic() {
        let src = "    push dx\n    push ax\n    pop  ax\n    pop  dx\n    push word [bp-14]\n    push word [bp-16]\n    pop  bx\n    pop  dx\n";
        assert_eq!(norm(&optimize(src)), ["mov dx, [bp-14]", "mov bx, [bp-16]"]);
    }

    #[test]
    fn hoists_over_independent_instructions_only() {
        let src = "    push ax\n    mov  ax, 0x0004\n    mov  bx, ax\n    pop  cx\n";
        assert_eq!(norm(&optimize(src)), ["mov cx, ax", "mov ax, 0x0004", "mov bx, 0x0004"]);
        let blocked = "    push ax\n    mov  cx, bx\n    add  cx, ax\n    pop  cx\n";
        assert_eq!(norm(&optimize(blocked)), norm(blocked));
        let label = "    push ax\n.L1:\n    pop  bx\n";
        assert_eq!(norm(&optimize(label)), norm(label));
        let dropped = "    push ax\n    add  sp, 2\n    pop  bx\n";
        assert_eq!(norm(&optimize(dropped)), norm(dropped));
    }

    #[test]
    fn keeps_memory_to_memory_and_aliasing_slots() {
        let mm = "    push word [bp-16]\n    pop  word [bp+8]\n";
        assert_eq!(norm(&optimize(mm)), norm(mm));
        let alias = "    push dx\n    mov  ax, [bp+10]\n    pop  word [bp+10]\n";
        assert_eq!(norm(&optimize(alias)), norm(alias));
        let disjoint = "    push dx\n    push ax\n    pop  word [bp+8]\n    pop  word [bp+10]\n";
        assert_eq!(norm(&optimize(disjoint)), ["mov word [bp+10], dx", "mov word [bp+8], ax"]);
    }

    #[test]
    fn folds_constant_operands_and_shifts() {
        let src = "    xor  ax, ax\n    push ax\n    mov  ax, 0x0008\n    push ax\n    pop  cx\n    pop  bx\n    pop  ax\n    pop  dx\n    call __rt_shl32\n    push dx\n    ret\n";
        assert_eq!(
            norm(&optimize(src)),
            ["pop ax", "pop dx", "mov dh, dl", "mov dl, ah", "mov ah, al", "xor al, al", "push dx", "ret"]
        );
        let flags = "    xor  ax, ax\n    mov  ax, 1\n    jz   .L1\n";
        assert_eq!(norm(&optimize(flags)), norm(flags));
        let dead_jb = "    test dx, dx\n    jb   .L1\n    ja   .L2\n";
        assert_eq!(norm(&optimize(dead_jb)), ["test dx, dx", "ja .L2"]);
        let dead_alu_and_dup_const = "    mov  dx, di\n    mov  ax, si\n    add  ax, 12\n    adc  dx, 0\n    mov  bx, ax\n    mov  ax, [es:bx]\n    xor  dx, dx\n    push dx\n    push ax\n    xor  ax, ax\n    push ax\n    xor  ax, ax\n    push ax\n    ret\n";
        assert_eq!(
            norm(&optimize(dead_alu_and_dup_const)),
            [
                "mov ax, si",
                "add ax, 12",
                "mov bx, ax",
                "mov ax, [es:bx]",
                "xor dx, dx",
                "push dx",
                "push ax",
                "xor ax, ax",
                "push ax",
                "push ax",
                "ret"
            ]
        );
        let call_dead_and_inc = "    mov  dx, di\n    mov  ax, si\n    add  ax, 1\n    adc  dx, 0\n    mov  bx, ax\n    push word [es:bx]\n    call far [__fptr_func_7]\n";
        assert_eq!(
            norm(&optimize(call_dead_and_inc)),
            ["mov ax, si", "inc ax", "mov bx, ax", "push word [es:bx]", "call far [__fptr_func_7]"]
        );
    }
}
