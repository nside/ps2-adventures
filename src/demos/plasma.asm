; ============================================================================
; plasma.asm - palette-cycled plasma for MCGA/VGA mode 13h (320x200, 256 colours)
; Target: 8086 real mode, DOS .COM. Any key exits.
;
; The picture is drawn once: each pixel is the sum of three sine waves, which
; gives a smooth field of palette indices. The motion is free: every frame only
; the 256 palette entries are rewritten, rotated by one step, during vertical
; retrace. That is 768 port writes per frame instead of 64,000 pixel writes,
; which is what makes it fluid on an 8 MHz 8086.
; ============================================================================
BITS 16
CPU 8086
ORG 0x0100

start:
    cld
    mov  ax, 0x0013
    int  0x10

    ; ---- draw: pixel = sin(x) + sin(y) + sin(x + y), all mod 256 ----
    mov  ax, 0xA000
    mov  es, ax
    xor  di, di
    xor  dx, dx                 ; DX = y
.row:
    xor  cx, cx                 ; CX = x
.col:
    mov  bx, cx
    xor  bh, bh                 ; x mod 256
    mov  al, [sine+bx]
    mov  bx, dx
    shl  bx, 1                  ; 2y, so the pattern repeats sooner vertically
    xor  bh, bh
    add  al, [sine+bx]
    mov  bx, cx
    add  bx, dx
    xor  bh, bh
    add  al, [sine+bx]
    stosb
    inc  cx
    cmp  cx, 320
    jb   .col
    inc  dx
    cmp  dx, 200
    jb   .row

    ; ---- animate: rotate the palette once per frame ----
.frame:
    mov  dx, 0x03DA
.wait_end:                      ; let any retrace in progress finish
    in   al, dx
    test al, 0x08
    jnz  .wait_end
.wait_start:                    ; then wait for the next one to begin
    in   al, dx
    test al, 0x08
    jz   .wait_start

    mov  dx, 0x03C8
    xor  al, al
    out  dx, al
    inc  dx                     ; 0x03C9: three writes per entry
    mov  bl, [phase]
    mov  cx, 256
.entry:
    xor  bh, bh
    mov  al, [sine+bx]          ; red
    shr  al, 1
    shr  al, 1
    out  dx, al
    mov  si, bx
    add  bl, 85
    mov  al, [sine+bx]          ; green, a third of a turn later
    shr  al, 1
    shr  al, 1
    out  dx, al
    add  bl, 85
    mov  al, [sine+bx]          ; blue, two thirds
    shr  al, 1
    shr  al, 1
    out  dx, al
    mov  bx, si
    inc  bl
    loop .entry
    inc  byte [phase]

    mov  ah, 0x01
    int  0x16
    jz   .frame

    xor  ah, ah
    int  0x16                   ; swallow the key
    mov  ax, 0x0003
    int  0x10
    mov  ax, 0x4C00
    int  0x21

phase: db 0

sine:                           ; 127.5 + 127.5 * sin(2*pi*i/256)
    db 128, 131, 134, 137, 140, 143, 146, 149, 152, 155, 158, 162, 165, 167, 170, 173
    db 176, 179, 182, 185, 188, 190, 193, 196, 198, 201, 203, 206, 208, 211, 213, 215
    db 218, 220, 222, 224, 226, 228, 230, 232, 234, 235, 237, 238, 240, 241, 243, 244
    db 245, 246, 248, 249, 250, 250, 251, 252, 253, 253, 254, 254, 254, 255, 255, 255
    db 255, 255, 255, 255, 254, 254, 254, 253, 253, 252, 251, 250, 250, 249, 248, 246
    db 245, 244, 243, 241, 240, 238, 237, 235, 234, 232, 230, 228, 226, 224, 222, 220
    db 218, 215, 213, 211, 208, 206, 203, 201, 198, 196, 193, 190, 188, 185, 182, 179
    db 176, 173, 170, 167, 165, 162, 158, 155, 152, 149, 146, 143, 140, 137, 134, 131
    db 128, 124, 121, 118, 115, 112, 109, 106, 103, 100,  97,  93,  90,  88,  85,  82
    db  79,  76,  73,  70,  67,  65,  62,  59,  57,  54,  52,  49,  47,  44,  42,  40
    db  37,  35,  33,  31,  29,  27,  25,  23,  21,  20,  18,  17,  15,  14,  12,  11
    db  10,   9,   7,   6,   5,   5,   4,   3,   2,   2,   1,   1,   1,   0,   0,   0
    db   0,   0,   0,   0,   1,   1,   1,   2,   2,   3,   4,   5,   5,   6,   7,   9
    db  10,  11,  12,  14,  15,  17,  18,  20,  21,  23,  25,  27,  29,  31,  33,  35
    db  37,  40,  42,  44,  47,  49,  52,  54,  57,  59,  62,  65,  67,  70,  73,  76
    db  79,  82,  85,  88,  90,  93,  97, 100, 103, 106, 109, 112, 115, 118, 121, 124
