//! Branch shortening, using the addresses from a first NASM assembly.
//!
//! 8086 conditional jumps reach only -128..+127 bytes, so the code generator
//! emits every conditional branch as a jump over a near `jmp`:
//!
//! ```text
//!     jz   .Lskip          ; condition false: skip
//!     jmp  near .Ltarget
//! .Lskip:
//! ```
//!
//! Where `.Ltarget` turns out to be in range this becomes `jnz .Ltarget`.
//! Bounds checks jump to the far-away `__trap`, so they are pointed at the
//! closest earlier `jmp near __trap` that stays in the program instead.
//!
//! Every rewrite removes bytes and none adds any, so distances measured in the
//! first assembly only shrink and every short jump stays in range.

use std::collections::HashMap;

const TRAP: &str = "__trap";

fn is_trap_target(target: &str) -> bool {
    target == TRAP || target.starts_with("__trap_s")
}

/// Start address of each source line, from a NASM listing of `asm`.
fn line_addresses(asm_lines: usize, listing: &str) -> (Vec<Option<u32>>, Vec<u32>) {
    let mut first = vec![None; asm_lines + 2];
    let mut section_break = vec![false; asm_lines + 2];
    let mut line_sec = vec![0u32; asm_lines + 2];
    let mut cur_sec = 0u32;
    for l in listing.lines() {
        let mut it = l.split_whitespace();
        let (Some(n), Some(second)) = (it.next(), it.next()) else { continue };
        let Ok(n) = n.parse::<usize>() else { continue };
        if second == "section" {
            cur_sec += 1;
            if n < section_break.len() {
                section_break[n] = true;
                line_sec[n] = cur_sec;
            }
            continue;
        }
        if n < line_sec.len() {
            line_sec[n] = cur_sec;
        }
        if second.len() != 8 {
            continue;
        }
        let Ok(addr) = u32::from_str_radix(second, 16) else { continue };
        if n < first.len() && first[n].is_none() {
            first[n] = Some(addr);
        }
    }
    // Propagate section id forward for blank/comment lines that NASM omits or doesn't emit code for.
    let mut sec_fwd = 0u32;
    let mut secs = vec![0u32; asm_lines];
    for n in 1..=asm_lines {
        if line_sec[n] != 0 {
            sec_fwd = line_sec[n];
        }
        secs[n - 1] = sec_fwd;
    }
    // A line without code (a label) starts where the next code does, never
    // crossing into a different NASM section (which resets `vstart=0`).
    let mut next = None;
    let mut out = vec![None; asm_lines];
    for n in (1..first.len()).rev() {
        if section_break[n] {
            next = None;
        } else if first[n].is_some() {
            next = first[n];
        }
        if n <= asm_lines {
            out[n - 1] = next;
        }
    }
    (out, secs)
}

fn label_of(line: &str) -> Option<&str> {
    let code = line.split(';').next()?.trim();
    code.strip_suffix(':').filter(|l| !l.contains(char::is_whitespace))
}

/// `(mnemonic, operand)` of a one-operand jump.
fn jump_of(line: &str) -> Option<(&str, &str)> {
    let code = line.split(';').next()?.trim();
    let (op, rest) = code.split_once(char::is_whitespace)?;
    if !op.starts_with('j') {
        return None;
    }
    let target = rest.trim();
    let target =
        target.strip_prefix("near").or_else(|| target.strip_prefix("short")).unwrap_or(target).trim();
    Some((op, target))
}

fn inverse(cc: &str) -> Option<&'static str> {
    Some(match cc {
        "jz" | "je" => "jnz",
        "jnz" | "jne" => "jz",
        "jb" | "jc" | "jnae" => "jae",
        "jae" | "jnb" | "jnc" => "jb",
        "jbe" | "jna" => "ja",
        "ja" | "jnbe" => "jbe",
        "jl" | "jnge" => "jge",
        "jge" | "jnl" => "jl",
        "jle" | "jng" => "jg",
        "jg" | "jnle" => "jle",
        "js" => "jns",
        "jns" => "js",
        "jo" => "jno",
        "jno" => "jo",
        "jp" | "jpe" => "jnp",
        "jnp" | "jpo" => "jp",
        _ => return None,
    })
}

fn short_reach(from_end: u32, to: u32) -> bool {
    (-128..=127).contains(&(to as i64 - from_end as i64))
}

/// Rewrites the compiled functions in `asm` (from `first_func` onward) given
/// the listing NASM produced for it.
pub fn relax(asm: &str, listing: &str, first_func: &str) -> String {
    let mut lines: Vec<String> = asm.lines().map(str::to_string).collect();
    let (addr, secs) = line_addresses(lines.len(), listing);
    let start = lines.iter().position(|l| l.starts_with(first_func)).unwrap_or(lines.len());
    let end = lines[start..]
        .iter()
        .position(|l| {
            l.starts_with("__init_data:") || l.starts_with("section .data") || l.starts_with("section data")
        })
        .map_or(lines.len(), |off| start + off);

    let mut label_line: HashMap<String, usize> = HashMap::new();
    let mut refs: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, l) in lines.iter().enumerate().take(end).skip(start) {
        if let Some(name) = label_of(l) {
            label_line.insert(name.to_string(), i);
            continue;
        }
        let code = l.split(';').next().unwrap_or("");
        for tok in code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.')) {
            if tok.starts_with(".L") || tok.starts_with("__") {
                refs.entry(tok.to_string()).or_default().push(i);
            }
        }
    }

    // `jmp near __trap*` lines kept so far: (address, label to jump to).
    let mut stubs: Vec<(u32, String)> = Vec::new();
    let mut new_labels: Vec<(usize, String)> = Vec::new();
    let mut i = start;
    while i < end {
        if lines[i].starts_with("section ") || label_of(&lines[i]).is_some_and(|l| !l.starts_with('.')) {
            // `.L` labels are local to the enclosing global label (and never cross sections).
            stubs.clear();
        }
        let Some(at) = addr[i] else {
            i += 1;
            continue;
        };
        let Some((cc, skip)) = jump_of(&lines[i]).map(|(c, s)| (c.to_string(), s.to_string())) else {
            i += 1;
            continue;
        };
        // Labels between the conditional jump and the `jmp` (other branches to it).
        let mut j = i + 1;
        let mut between = Vec::new();
        while let Some(l) = lines.get(j).and_then(|l| label_of(l)) {
            between.push(l.to_string());
            j += 1;
        }
        let pattern =
            inverse(&cc).zip(lines.get(j).and_then(|l| jump_of(l))).filter(|(_, (op, _))| *op == "jmp");
        let Some((inv, (_, far))) = pattern else {
            if jump_of(&lines[i]).is_some_and(|(op, t)| op == "jmp" && is_trap_target(t)) {
                stubs.push((at, stub_label(&mut new_labels, &label_line, i)));
            }
            i += 1;
            continue;
        };
        let far = far.to_string();
        if lines.get(j + 1).and_then(|l| label_of(l)) != Some(skip.as_str()) {
            i += 1;
            continue;
        }
        let target = if is_trap_target(&far) {
            stubs.iter().rev().find(|(s, _)| short_reach(at + 2, *s)).map(|(s, l)| (*s, l.clone()))
        } else {
            label_line
                .get(&far)
                .filter(|&&tl| secs[tl] == secs[i])
                .and_then(|&t| addr[t])
                .filter(|&t| short_reach(at + 2, t))
                .map(|t| (t, far.clone()))
        };
        // Other branches into the `jmp` must reach the new target too.
        let others_ok = |t: u32| {
            between.iter().all(|b| {
                refs.get(b).is_none_or(|rs| {
                    rs.iter().all(|&r| match jump_of(&lines[r]) {
                        Some(("jmp", _)) if lines[r].contains("near") => true,
                        Some((op, _)) if op != "jmp" => addr[r].is_some_and(|a| short_reach(a + 2, t)),
                        _ => false,
                    })
                })
            })
        };
        match target.filter(|&(t, _)| others_ok(t)) {
            Some((_, label)) => {
                for b in &between {
                    for &r in refs.get(b).map(Vec::as_slice).unwrap_or(&[]) {
                        let (op, _) = jump_of(&lines[r]).unwrap();
                        let op = op.to_string();
                        let near = if op == "jmp" { "near " } else { "" };
                        lines[r] = format!("    {op:<4} {near}{label}");
                    }
                }
                lines[i] = format!("    {inv:<4} {label}");
                lines[j].clear();
            }
            None => {
                if is_trap_target(&far) {
                    if let Some(a) = addr[j] {
                        stubs.push((a, stub_label(&mut new_labels, &label_line, j)));
                    }
                }
            }
        }
        i = j + 1;
    }

    let mut out = String::with_capacity(asm.len());
    let mut new_labels = new_labels.into_iter().peekable();
    for (i, l) in lines.iter().enumerate() {
        while new_labels.peek().is_some_and(|(at, _)| *at == i) {
            out.push_str(&new_labels.next().unwrap().1);
            out.push_str(":\n");
        }
        if l.is_empty() && i >= start && i < end {
            continue;
        }
        let l = if i >= start && i < end { l.replacen("jmp  near .L", "jmp  .L", 1) } else { l.clone() };
        out.push_str(&l);
        out.push('\n');
    }
    out
}

/// A label for the `jmp near __trap` at line `at`: an existing label right
/// before it, or a new one inserted there.
fn stub_label(
    new_labels: &mut Vec<(usize, String)>,
    label_line: &HashMap<String, usize>,
    at: usize,
) -> String {
    if let Some((name, _)) = label_line.iter().find(|(_, &l)| l + 1 == at) {
        return name.clone();
    }
    let name = format!(".Ltrap{at}");
    new_labels.push((at, name.clone()));
    name
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listing(asm: &str, sizes: &[u32]) -> String {
        let mut a = 0;
        let mut out = String::new();
        for (n, (_, size)) in asm.lines().zip(sizes).enumerate() {
            if *size > 0 {
                out.push_str(&format!("{:6} {a:08X} 00\n", n + 1));
            }
            a += size;
        }
        out
    }

    #[test]
    fn shortens_branches_in_range_only() {
        let asm = "__func_1:\n    jz   .L2\n    jmp  near .L3\n.L2:\n    nop\n.L3:\n    jz   .L4\n    jmp  near .L9\n.L4:\n    times 200 nop\n.L9:\n    ret\n";
        let sizes = [0, 2, 3, 0, 1, 0, 2, 3, 0, 200, 0, 1];
        let out = relax(asm, &listing(asm, &sizes), "__func_");
        assert!(out.contains("    jnz  .L3\n"), "{out}");
        assert!(out.contains("    jz   .L4\n    jmp  .L9\n"), "{out}");
    }

    #[test]
    fn points_bounds_checks_at_an_earlier_trap_jump() {
        let asm = "__func_1:\n    jz   .L1\n    jmp  near __trap\n.L1:\n    nop\n    jnz  .L3\n    jbe  .L2\n.L3:\n    jmp  near __trap\n.L2:\n    ret\n";
        let sizes = [0, 2, 3, 0, 1, 2, 2, 0, 3, 0, 1];
        let out = relax(asm, &listing(asm, &sizes), "__func_");
        assert_eq!(
            out,
            "__func_1:\n    jz   .L1\n.Ltrap2:\n    jmp  near __trap\n.L1:\n    nop\n    jnz  .Ltrap2\n    ja   .Ltrap2\n.L3:\n.L2:\n    ret\n"
        );
    }

    #[test]
    fn handles_multisection_exe_listing() {
        let asm = concat!(
            "section .hdr start=0 vstart=0\n",
            "    db \"MZ\"\n",
            "section .text follows=.hdr align=16 vstart=0\n",
            "; ---- func #0 ----\n",
            "__func_0:\n",
            "    jz   .L2\n",
            "    jmp  near .L3\n",
            ".L2:\n",
            "    nop\n",
            ".L3:\n",
            "    ret\n",
            "__init_data:\n",
            "    ret\n",
            "section .data follows=.text align=16 vstart=0\n",
            "__data_0:\n",
            "    db 0x01\n",
        );
        let lst = concat!(
            "     1                                  section .hdr start=0 vstart=0\n",
            "     2 00000000 4D5A                        db \"MZ\"\n",
            "     3                                  section .text follows=.hdr align=16 vstart=0\n",
            "     4                                  ; ---- func #0 ----\n",
            "     5                                  __func_0:\n",
            "     6 00000000 7403                        jz   .L2\n",
            "     7 00000002 E90100                      jmp  near .L3\n",
            "     8                                  .L2:\n",
            "     9 00000005 90                          nop\n",
            "    10                                  .L3:\n",
            "    11 00000006 C3                          ret\n",
            "    12                                  __init_data:\n",
            "    13 00000007 C3                          ret\n",
            "    14                                  section .data follows=.text align=16 vstart=0\n",
            "    15                                  __data_0:\n",
            "    16 00000000 01                          db 0x01\n",
        );
        let out = relax(asm, lst, "; ---- func #");
        assert!(out.contains("    jnz  .L3\n"), "{out}");
        assert!(out.contains("section .data follows=.text align=16 vstart=0\n__data_0:\n    db 0x01\n"));
    }
}
