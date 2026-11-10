; Hand-entered DEBUG loader for the improvised DB9/DB25-null-modem-to-LPT link.
; RTS reaches LPT D3 and provides the clock. DTR reaches LPT D4 and provides
; data. Receives 256 bytes at CS:0140, then jumps there.
BITS 16
CPU 8086
ORG 0x0100

start:
    push cs
    pop  ds
    nop
    mov  dx, 0x0378
    mov  di, 0x0140
    ; DEBUG does not guarantee the incoming value of CX. CH is our 8-bit
    ; boundary counter; clear it before receiving the first bit.
    xor  ch, ch

.byte:
    in   al, dx
    test al, 0x08
    jz   .byte

    ; SHR count 5 leaves original D4 in CF for the following RCR.
    mov  cl, 5
.bit:
    in   al, dx
    test al, 0x08
    jz   .bit
    shr  al, cl
    rcr  byte [di], 1
.low:
    in   al, dx
    test al, 0x08
    jnz  .low
    add  ch, 0x20
    jnz  .bit
    inc  di
    cmp  di, 0x0240
    jb   .bit
    jmp  short 0x0140
