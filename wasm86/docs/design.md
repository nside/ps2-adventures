# How wasm86 works

## Why go through WebAssembly

There is no LLVM backend for the 8086, and writing one means teaching LLVM
about segmented 16-bit real mode. `wasm32v1-none`, however, is a stable,
tier-2 Rust target whose output is already close to what an 8086 can do: a
stack machine with 32- and 64-bit integers, structured control flow, and one
flat linear memory. If that memory is limited to a single 64 KB page, every
pointer fits in one segment and becomes a 16-bit offset.

So `rustc` and LLVM do all the hard work (type checking, inlining, LTO, dead
code elimination), and wasm86 only has to translate a small, well-specified
instruction set.

## Translation

Each WebAssembly function becomes one 8086 procedure with a `BP` frame.
Parameters sit above `BP` where the caller pushed them; other locals sit below.

The WebAssembly operand stack maps directly onto the 8086 stack. An `i32` is
two words, so `i32.add` pops into `DX:AX` and `CX:BX`, adds with `ADD`/`ADC`,
and pushes the result. Structured control flow (`block`, `loop`, `if`, `br`,
`br_table`) becomes labels and jumps. Because WebAssembly's validation rules
fix the stack height at every point, the translator always knows how many
words to discard at a branch.

Operations the 8086 lacks are runtime helpers written in assembly:
32-bit multiply, divide and shifts, all 64-bit arithmetic, and the bulk memory
copies. Only the helpers and host functions a program uses end up in it.

Comparisons that feed a branch are fused into a compare-and-jump instead of
first producing a 0 or 1 value.

## Peephole optimization

A naive stack translation pushes every result and pops it again a moment
later. The peephole pass works on each function's assembly text and:

- turns `PUSH`/`POP` pairs into `MOV`s or removes them, moving them across
  instructions that do not interfere;
- tracks constants in registers and folds them into immediates;
- expands constant shifts inline;
- deletes register loads whose values are never read, following jumps to check;
- rewrites load, operate, store sequences on a local into one memory operand
  instruction.

It shrinks the examples by 16 to 21 percent. The `--no-peephole` flag turns
it off, which is the first step when looking for a miscompile.

## Testing

The `selftest` example hashes the results of a few thousand integer
operations chosen around edge cases (sign boundaries, shifts by 0, 31, 32 and
63, division by negative numbers, unaligned copies). The integration test runs
the same code natively and the compiled `.COM` under an emulator, with and
without the optimizer, and requires identical output.

## Performance

The generated code is several times slower than hand-written assembly. Most of
the cost comes from 32-bit `usize` and `i32` values that need two registers
and two instructions for everything, and from locals that live in memory
rather than registers.
