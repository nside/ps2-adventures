; ============================================================================
; banner.asm - CP437 16-color hardware splash banner for IBM PS/2 Model 25
; Target: 8086 real mode, DOS .COM (80x25 color text mode 03h, B800:0000)
;
; Probes live BIOS/DOS hardware state (conventional RAM, ROM BIOS date & model
; byte, PC-DOS version, fixed disk 80h CHS geometry, and MON25 TSR presence),
; renders a 17x80 CP437 block-art splash directly to video RAM, parks the
; cursor cleanly underneath on row 18, and returns to DOS.
; ============================================================================
BITS 16
CPU 8086
ORG 0x0100

start:
    cld
    push cs
    pop  ds
    push cs
    pop  es

    ; ---- 1. Conventional RAM (INT 12h -> AX = KB) ----
    int  0x12
    mov  di, row_08 + 39
    call fmt_u16_3

    ; ---- 2. ROM BIOS release date (F000:FFF5, 8 bytes) & Model ID (FFFE) ----
    push ds
    mov  ax, 0xF000
    mov  ds, ax
    mov  si, 0xFFF5
    mov  di, row_09 + 39
    mov  cx, 8
    rep  movsb
    mov  al, [0xFFFE]
    pop  ds
    mov  di, row_09 + 68
    call fmt_hex8

    ; ---- 3. PC-DOS version (INT 21h AH=30h -> AL=major, AH=minor) ----
    mov  ah, 0x30
    int  0x21
    push ax
    and  al, 0x0F
    add  al, '0'
    mov  [row_10 + 50], al
    pop  ax
    mov  al, ah
    xor  ah, ah
    mov  di, row_10 + 52
    call fmt_u8_2

    ; ---- 4. Fixed Disk 0x80 geometry (INT 13h AH=08h) ----
    push es
    mov  ah, 0x08
    mov  dl, 0x80
    int  0x13                   ; CH=cyl[7:0], CL=cyl[9:8]:sec[5:0], DH=max_head
    pop  es
    jc   .check_mon
    push dx
    push cx
    mov  al, ch
    mov  ah, cl
    mov  cl, 6
    shr  ah, cl
    inc  ax                     ; cylinders = max_cyl + 1
    mov  di, row_11 + 43
    call fmt_u16_3
    pop  cx
    pop  dx
    mov  al, dh
    inc  al                     ; heads = max_head + 1
    add  al, '0'
    mov  [row_11 + 49], al
    mov  al, cl
    and  al, 0x3F               ; sectors per track
    xor  ah, ah
    mov  di, row_11 + 53
    call fmt_u8_2

.check_mon:
    ; ---- 5. Check whether MON25 owns IRQ4 (INT 0Ch signature at ES:0103) ----
    push es
    mov  ax, 0x350C
    int  0x21
    mov  si, mon_sig
    mov  di, 0x0103
    mov  cx, 5
    repe cmpsb
    pop  es
    je   .mon_up
    mov  byte [mon_live], 0
    mov  si, msg_standalone
    mov  di, row_13 + 39
    mov  cx, 36
    rep  movsb
    mov  si, msg_crt_idle
    mov  di, row_10 + 8
    mov  cx, 12
    rep  movsb
.mon_up:

    ; ---- 6. Set 80x25 color text mode & clear screen with IBM Blue (17h) ----
    mov  ax, 0x0003
    int  0x10
    mov  ax, 0x0600
    mov  bh, 0x17
    xor  cx, cx
    mov  dx, 0x184F
    int  0x10

    ; ---- 7. Blit 17x80 CP437 canvas + per-cell color attributes to B800h ----
    mov  ax, 0xB800
    mov  es, ax
    xor  di, di
    mov  si, canvas
    xor  dh, dh                 ; DH = row (0..16)
.row_loop:
    xor  dl, dl                 ; DL = col (0..79)
.col_loop:
    lodsb
    call cell_attr              ; AH = color attribute for (DH=row, DL=col)
    stosw
    inc  dl
    cmp  dl, 80
    jb   .col_loop
    inc  dh
    cmp  dh, 17
    jb   .row_loop

    ; ---- 8. Park cursor at row 18, col 0 so DOS prompt appears cleanly ----
    mov  ah, 0x02
    xor  bh, bh
    mov  dx, 0x1200
    int  0x10

    mov  ax, 0x4C00
    int  0x21

; ----------------------------------------------------------------------------
; cell_attr: returns AH = attribute for DH = row (0..16), DL = col (0..79).
; Preserves AL, SI, DI, DX.
; ----------------------------------------------------------------------------
cell_attr:
    ; Outer frame & horizontal dividers
    cmp  dh, 0
    je   .frame
    cmp  dh, 2
    je   .frame
    cmp  dh, 6
    je   .frame
    cmp  dh, 16
    je   .frame
    cmp  dl, 0
    je   .frame
    cmp  dl, 79
    je   .frame
    cmp  dh, 7
    jb   .top_half
    cmp  dl, 27
    je   .frame

    ; Lower split: left CRT illustration (1..26) vs right telemetry (28..78)
    cmp  dl, 27
    ja   .telemetry

    ; Inner phosphor CRT glass (rows 8..11, cols 7..20)
    cmp  dh, 8
    jb   .crt_body
    cmp  dh, 11
    ja   .crt_bays
    cmp  dl, 7
    jb   .crt_body
    cmp  dl, 20
    ja   .crt_body
    cmp  dh, 8
    je   .crt_glass_border
    cmp  dh, 11
    je   .crt_glass_border
    cmp  dl, 7
    je   .crt_glass_border
    cmp  dl, 20
    je   .crt_glass_border
    mov  ah, 0x0A               ; Phosphor green on black CRT screen
    ret
.crt_glass_border:
    mov  ah, 0x02               ; Dark green inner bezel on black
    ret
.crt_bays:
    cmp  dh, 12
    jne  .crt_body
    cmp  dl, 7
    jb   .crt_body
    cmp  dl, 11
    jbe  .frame                 ; [IBM] badge in bright cyan
    cmp  dl, 13
    jb   .crt_body
    cmp  dl, 16
    jbe  .floppy_btn            ; [==] blue floppy eject button
    cmp  dl, 20
    jbe  .yellow                ; [::] 20MB fixed disk bay
.crt_body:
    mov  ah, 0x1F               ; Bright white CRT housing & keyboard
    ret
.floppy_btn:
    mov  ah, 0x19               ; Bright blue on blue
    ret

.telemetry:
    cmp  dh, 15
    je   .frame                 ; Tagline in bright cyan
    cmp  dl, 38
    jbe  .yellow                ; Field labels (ARCH..UPLINK) in yellow
    cmp  dh, 13
    jne  .white
    cmp  byte [mon_live], 0
    je   .muted
    mov  ah, 0x1A               ; Bright green when MON25 is resident
    ret
.muted:
    mov  ah, 0x17
    ret

.top_half:
    cmp  dh, 1
    jne  .logo
    cmp  dl, 6
    jbe  .frame
    cmp  dl, 73
    jae  .frame
    jmp  short .white
.logo:
    cmp  dl, 19
    jbe  .frame                 ; "IBM" in bright cyan
    cmp  dl, 40
    jbe  .white                 ; "PS/2" in bright white
.yellow:
    mov  ah, 0x1E               ; "MODEL 25" in bright yellow
    ret
.frame:
    mov  ah, 0x1B               ; Bright cyan on IBM blue
    ret
.white:
    mov  ah, 0x1F               ; Bright white on IBM blue
    ret

; ----------------------------------------------------------------------------
; Formatting helpers (write ASCII digits at ES:DI)
; ----------------------------------------------------------------------------
fmt_u16_3:                      ; AX -> 3 decimal digits at ES:DI
    xor  dx, dx
    mov  bx, 100
    div  bx
    add  al, '0'
    stosb
    mov  ax, dx
    ; fall through to fmt_u8_2

fmt_u8_2:                       ; AX (0..99) -> 2 decimal digits at ES:DI
    mov  bl, 10
    div  bl
    add  al, '0'
    stosb
    mov  al, ah
    add  al, '0'
    stosb
    ret

fmt_hex8:                       ; AL -> 2 uppercase hex digits at ES:DI
    push ax
    mov  cl, 4
    shr  al, cl
    call .nib
    pop  ax
    and  al, 0x0F
.nib:
    add  al, '0'
    cmp  al, '9'
    jbe  .out
    add  al, 7
.out:
    stosb
    ret

mon_live:       db 1
mon_sig:        db "MON25"
msg_standalone: db "Standalone (COM1 03F8h Idle)        "
msg_crt_idle:   db " DOS Ready  "

; ----------------------------------------------------------------------------
; 17 x 80 CP437 character canvas (1,360 bytes)
; ----------------------------------------------------------------------------
canvas:
row_00:
    db 0xC9
    times 78 db 0xCD
    db 0xBB
row_01:
    db 0xBA, " ", 0xB0, 0xB1, 0xB2, 0xDB, "  I B M   P E R S O N A L   S Y S T E M / 2   ", 0xF9, "   8 5 2 5 - 0 0 4   ", 0xDB, 0xB2, 0xB1, 0xB0, " ", 0xBA
row_02:
    db 0xCC
    times 78 db 0xCD
    db 0xB9
row_03:
    db 0xBA, "  ", 0xDF, 0xDB, 0xDF, " ", 0xDB, 0xDF, 0xDF, 0xDC, " ", 0xDB, 0xDF, 0xDC, 0xDF, 0xDB, "   ", 0xDB, 0xDF, 0xDF, 0xDC, " ", 0xDB, 0xDF, 0xDF, 0xDF, "   ", 0xDC, 0xDF, " ", 0xDF, 0xDF, 0xDF, 0xDB, "   ", 0xDB, 0xDF, 0xDC, 0xDF, 0xDB, " ", 0xDC, 0xDF, 0xDF, 0xDC, " ", 0xDB, 0xDF, 0xDF, 0xDC, " ", 0xDB, 0xDF, 0xDF, 0xDF, " ", 0xDB, "     ", 0xDF, 0xDF, 0xDF, 0xDB, " ", 0xDB, 0xDF, 0xDF, "  ", 0xBA
row_04:
    db 0xBA, "   ", 0xDB, "  ", 0xDB, 0xDF, 0xDF, 0xDC, " ", 0xDB, " ", 0xDF, " ", 0xDB, "   ", 0xDB, 0xDC, 0xDC, 0xDF, " ", 0xDF, 0xDF, 0xDF, 0xDC, "  ", 0xDC, 0xDF, "   ", 0xDC, 0xDF, 0xDF, "   ", 0xDB, " ", 0xDF, " ", 0xDB, " ", 0xDB, "  ", 0xDB, " ", 0xDB, "  ", 0xDB, " ", 0xDB, 0xDF, 0xDF, "  ", 0xDB, "     ", 0xDC, 0xDF, 0xDF, "  ", 0xDF, 0xDF, 0xDC, "  ", 0xBA
row_05:
    db 0xBA, "  ", 0xDF, 0xDF, 0xDF, " ", 0xDF, 0xDF, 0xDF, "  ", 0xDF, "   ", 0xDF, "   ", 0xDF, "    ", 0xDF, 0xDF, 0xDF, 0xDF, " ", 0xDF, "    ", 0xDF, 0xDF, 0xDF, 0xDF, "   ", 0xDF, "   ", 0xDF, "  ", 0xDF, 0xDF, "  ", 0xDF, 0xDF, 0xDF, "  ", 0xDF, 0xDF, 0xDF, 0xDF, " ", 0xDF, 0xDF, 0xDF, 0xDF, "  ", 0xDF, 0xDF, 0xDF, 0xDF, " ", 0xDF, 0xDF, 0xDF, "  ", 0xBA
row_06:
    db 0xCC
    times 26 db 0xCD
    db 0xCB
    times 51 db 0xCD
    db 0xB9
row_07:
    db 0xBA, "    ", 0xDA, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xBF, "    ", 0xBA, "  ARCH   : Intel 8086 Real Mode @ 8 MHz            ", 0xBA
row_08:
    db 0xBA, "    ", 0xB3, " ", 0xDA, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xBF, " ", 0xB3, "    ", 0xBA, "  MEMORY : 000 KB Conventional RAM (INT 12h)       ", 0xBA
row_09:
    db 0xBA, "    ", 0xB3, " ", 0xB3, " C>MON25 /R ", 0xB3, " ", 0xB3, "    ", 0xBA, "  BIOS   : 00/00/00  ", 0xF9, "  System Model ID 00h        ", 0xBA
row_10:
    db 0xBA, "    ", 0xB3, " ", 0xB3, " Link Ready ", 0xB3, " ", 0xB3, "    ", 0xBA, "  OS     : IBM PC-DOS 0.00                         ", 0xBA
row_11:
    db 0xBA, "    ", 0xB3, " ", 0xC0, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xD9, " ", 0xB3, "    ", 0xBA, "  DISK 0 : CHS 000 / 0 / 00  (Fixed Disk 80h)      ", 0xBA
row_12:
    db 0xBA, "    ", 0xB3, " [IBM] [", 0xCD, 0xCD, "][::] ", 0xB3, "    ", 0xBA, "  VIDEO  : MCGA / VGA Color Text (80x25, B800h)    ", 0xBA
row_13:
    db 0xBA, "    ", 0xC0, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC2, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xD9, "    ", 0xBA, "  UPLINK : MON25 Resident on COM1 (03F8h, IRQ4)    ", 0xBA
row_14:
    db 0xBA, "      ", 0xDA, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC1, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xBF, "      ", 0xBA, "                                                   ", 0xBA
row_15:
    db 0xBA, "      ", 0xC0, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xC4, 0xD9, "      ", 0xBA, "  ", 0x22, "No floppy drive needed ", 0xC4, 0xC4, " driven over RS-232.", 0x22, "  ", 0xBA
row_16:
    db 0xC8
    times 26 db 0xCD
    db 0xCA
    times 51 db 0xCD
    db 0xBC
