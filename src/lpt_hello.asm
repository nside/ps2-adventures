; =============================================================================
; IBM PS/2 Model 25 (8525-004) Parallel-to-Serial Link Verification & ROM Dump
; Loaded at 0x0120 via LPT1 (0x0378) synchronous clock/data link.
; 1. Prints green banner on PS/2 MCGA screen via INT 10h
; 2. Switches LPT1 back to output mode (0x65 bit 7 = 1)
; 3. Streams 64 KB System BIOS + ROM BASIC (F000:0000..FFFF) @ 9600 8N1
; =============================================================================
BITS 16
CPU 8086
ORG 0x0140

start:
    push cs
    pop  ds
    mov  si, msg_banner
.print_loop:
    lodsb
    test al, al
    jz   .switch_output
    mov  ah, 0x0E
    mov  bx, 0x000A
    int  0x10
    jmp  .print_loop

.switch_output:
    cli
    ; IBM Model 25 System Board Control register, port 65h:
    ; bit 7 = 1 enables the parallel-port output buffer. The receiver must
    ; enter with 1Eh (bit 7 clear); switch to 9Eh only after reception.
    mov  al, 0x9E
    out  0x65, al
    mov  dx, 0x037A
    mov  al, 0x04
    out  dx, al
    mov  dx, 0x0378
    mov  al, 0x24
    out  dx, al

    ; Idle settle delay (~50ms)
    xor  cx, cx
    loop $

    ; Stream F000:0000 (64 KB) at 9600 baud (cx=47 loop delay on 8 MHz 8086)
    mov  ax, 0xF000
    mov  ds, ax
    xor  si, si
.byte_loop:
    lodsb
    mov  ah, 0xFF
    shl  ax, 1
    mov  bx, ax
    mov  di, 11
.bit_loop:
    mov  al, 0x24
    shr  bx, 1
    jc   .drive
    mov  al, 0x05
.drive:
    out  dx, al
    mov  cx, 47
    loop $
    dec  di
    jnz  .bit_loop
    test si, si
    jnz  .byte_loop

    sti
    int  3

msg_banner:
    db 13, 10, "=== MAC -> PS/2 LINK ACTIVE! STREAMING 64KB BIOS ROM... ===", 13, 10, 0
