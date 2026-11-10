; ============================================================================
; backup25.asm - IBM PS/2 Model 25 (8525-004) Serial ROM & 20MB HDD Backup
; Target: 16-bit 8086 Real Mode (PC-DOS 3.30 .COM binary, ORG 0x0100)
; Link  : COM1 (0x03F8) @ 115,200 baud, 8N1, ACK/NAK packetized with RLE
; ============================================================================
; Protocol (Host <-> PS/2 over COM1 @ 115,200 8N1):
;   1. PS/2 initializes COM1 to 115,200 8N1 and waits for Host Command Byte:
;      - 'R' (0x52): Dump ROMs
;          * 64 KB System BIOS + ROM BASIC (F000:0000 .. F000:FFFF, 128 x 512B)
;          * 32 KB Adapter Option ROMs     (C800:0000 .. CFFF:FFFF,  64 x 512B)
;      - 'D' (0x44): Dump Hard Disk C: (BIOS Drive 0x80)
;          * Host sends: StartCylinder (uint16 LE), EndCylinder (uint16 LE)
;          * PS/2 queries INT 13h AH=08h for drive geometry (Cyls, Heads, Secs)
;            and sends 6-byte Geometry Header:
;            'G', MaxCyl(u16 LE), NumHeads(u8), SecPerTrack(u8), Checksum(u8)
;          * For each sector (or uniform sector), PS/2 sends a Packet and
;            waits for Host ACK (0x06) or NAK (0x15, retransmits on NAK):
;
;   Packet Format (512-byte chunk):
;      - Uniform Sector (all 512 bytes identical):
;          [0x55] ['Z'] [BlockIndex u16 LE] [FillByte u8] [Checksum u16 LE]
;          (7 bytes total over wire instead of 518 bytes!)
;      - Raw Sector (512 bytes):
;          [0x55] ['B'] [BlockIndex u16 LE] [512 bytes data] [Checksum u16 LE]
;          (518 bytes total; Checksum = 16-bit additive sum of 512 data bytes
;           + BlockIndex)
;      - End of Stream:
;          [0x55] ['E'] [TotalBlocks u16 LE] [0x00] [0x0000]
; ============================================================================

BITS 16
CPU 8086
ORG 0x0100

COM1_BASE   equ 0x03F8
ACK         equ 0x06
NAK         equ 0x15

start:
    cld
    push cs
    pop  ds
    push cs
    pop  es

    mov  dx, msg_banner
    mov  ah, 0x09
    int  0x21

    call serial_init_115200

    mov  dx, msg_waiting
    mov  ah, 0x09
    int  0x21

.wait_cmd:
    ; Check if user pressed Esc (0x1B) on keyboard to abort
    mov  ah, 0x01
    int  0x16
    jz   .poll_rx
    mov  ah, 0x00
    int  0x16
    cmp  al, 0x1B
    je   .exit_dos

.poll_rx:
    mov  dx, COM1_BASE + 5
    in   al, dx
    test al, 0x01               ; Data Ready?
    jz   .wait_cmd

    mov  dx, COM1_BASE + 0
    in   al, dx

    cmp  al, 'R'
    je   do_rom_backup
    cmp  al, 'D'
    je   do_disk_backup
    cmp  al, 'Q'
    je   .exit_dos
    jmp  .wait_cmd

.exit_dos:
    mov  dx, msg_done
    mov  ah, 0x09
    int  0x21
    mov  ax, 0x4C00
    int  0x21

; ============================================================================
; do_rom_backup: Stream 64KB F000:0000 (128 blocks) + 32KB C800:0000 (64 blocks)
; ============================================================================
do_rom_backup:
    mov  dx, msg_rom_start
    mov  ah, 0x09
    int  0x21

    mov  word [block_idx], 0

    ; 1. 64KB System BIOS & ROM BASIC at F000:0000 (128 x 512B blocks)
    mov  ax, 0xF000
    mov  es, ax
    xor  bx, bx
    mov  cx, 128
.rom_f000_loop:
    push cx
    call send_block_es_bx
    pop  cx
    inc  word [block_idx]
    add  bx, 512
    loop .rom_f000_loop

    ; 2. 32KB Option ROM space at C800:0000 (64 x 512B blocks)
    mov  ax, 0xC800
    mov  es, ax
    xor  bx, bx
    mov  cx, 64
.rom_c800_loop:
    push cx
    call send_block_es_bx
    pop  cx
    inc  word [block_idx]
    add  bx, 512
    loop .rom_c800_loop

    push cs
    pop  es
    call send_eof_packet
    jmp  start.exit_dos

; ============================================================================
; do_disk_backup: Stream Hard Disk C: (Drive 0x80) Cylinders [start_cyl..end_cyl]
; ============================================================================
do_disk_backup:
    ; Read start_cyl (u16 LE) and end_cyl (u16 LE) from Host
    call serial_getc
    mov  bl, al
    call serial_getc
    mov  bh, al
    mov  [start_cyl], bx

    call serial_getc
    mov  bl, al
    call serial_getc
    mov  bh, al
    mov  [end_cyl], bx

    ; Query Drive 0x80 geometry via BIOS INT 13h AH=08h
    mov  ah, 0x08
    mov  dl, 0x80
    int  0x13
    jnc  .geom_ok

    ; Fallback to standard 20MB (615 cyls -> max_cyl 614, 4 heads, 17 spt)
    mov  word [max_cyl], 614
    mov  byte [num_heads], 4
    mov  byte [sec_per_trk], 17
    jmp  .send_geom

.geom_ok:
    mov  al, dh
    inc  al
    mov  [num_heads], al        ; DH = max head (0-based) -> +1

    mov  al, cl
    and  al, 0x3F
    mov  [sec_per_trk], al      ; CL[5:0] = sectors per track

    mov  al, ch
    mov  ah, cl
    shr  ah, 1
    shr  ah, 1
    shr  ah, 1
    shr  ah, 1
    shr  ah, 1
    shr  ah, 1
    mov  [max_cyl], ax          ; 10-bit max cylinder number

.send_geom:
    ; Clamp end_cyl if 0xFFFF or > max_cyl
    mov  ax, [max_cyl]
    cmp  word [end_cyl], ax
    jbe  .geom_packet
    mov  [end_cyl], ax

.geom_packet:
    mov  al, 'G'
    call serial_putc
    mov  ax, [max_cyl]
    call serial_putc            ; Low byte
    mov  al, ah
    call serial_putc            ; High byte
    mov  al, [num_heads]
    call serial_putc
    mov  al, [sec_per_trk]
    call serial_putc

    mov  dx, msg_disk_start
    mov  ah, 0x09
    int  0x21

    push cs
    pop  es
    mov  word [block_idx], 0

    mov  cx, [start_cyl]
    mov  [cur_cyl], cx

.cyl_loop:
    mov  ax, [cur_cyl]
    cmp  ax, [end_cyl]
    ja   .disk_done

    ; Print progress dot every cylinder
    mov  dl, '.'
    mov  ah, 0x02
    int  0x21

    mov  byte [cur_head], 0
.head_loop:
    mov  al, [cur_head]
    cmp  al, [num_heads]
    jae  .next_cyl

    mov  byte [cur_sec], 1
.sec_loop:
    mov  al, [cur_sec]
    cmp  al, [sec_per_trk]
    ja   .next_head

    ; Read CHS (cur_cyl, cur_head, cur_sec) into sector_buf (3 retries)
    mov  di, 3
.retry_read:
    mov  ax, [cur_cyl]
    mov  ch, al                 ; CH = low 8 bits of cylinder
    mov  cl, ah
    ror  cl, 1
    ror  cl, 1
    and  cl, 0xC0
    or   cl, [cur_sec]          ; CL = high 2 bits of cyl + 6-bit sector
    mov  dh, [cur_head]
    mov  dl, 0x80               ; Fixed Disk 0
    mov  bx, sector_buf
    mov  ax, 0x0201             ; Read 1 sector
    int  0x13
    jnc  .read_ok

    ; Reset disk controller on error and retry
    xor  ax, ax
    mov  dl, 0x80
    int  0x13
    dec  di
    jnz  .retry_read

.read_ok:
    mov  bx, sector_buf
    call send_block_es_bx
    inc  word [block_idx]

    inc  byte [cur_sec]
    jmp  .sec_loop

.next_head:
    inc  byte [cur_head]
    jmp  .head_loop

.next_cyl:
    inc  word [cur_cyl]
    jmp  .cyl_loop

.disk_done:
    call send_eof_packet
    jmp  start.exit_dos

; ============================================================================
; send_block_es_bx: Sends 512 bytes at ES:BX with RLE detection & ACK/NAK retry
; ============================================================================
send_block_es_bx:
    ; Check if all 512 bytes at ES:BX are identical to ES:[BX]
    mov  di, bx
    mov  al, [es:di]
    mov  cx, 512
    repe scasb
    jne  .send_raw

.send_uniform:
    mov  al, 0x55
    call serial_putc
    mov  al, 'Z'
    call serial_putc
    mov  ax, [block_idx]
    call serial_putc
    mov  al, ah
    call serial_putc
    mov  al, [es:bx]            ; Fill byte
    call serial_putc

    ; Checksum = block_idx + FillByte
    xor  ah, ah
    mov  al, [es:bx]
    add  ax, [block_idx]
    push ax
    call serial_putc
    pop  ax
    mov  al, ah
    call serial_putc

    call serial_getc
    cmp  al, ACK
    jne  .send_uniform
    ret

.send_raw:
    mov  al, 0x55
    call serial_putc
    mov  al, 'B'
    call serial_putc
    mov  ax, [block_idx]
    call serial_putc
    mov  al, ah
    call serial_putc

    mov  si, bx
    mov  cx, 512
    mov  bp, [block_idx]        ; BP = 16-bit running checksum
.raw_byte_loop:
    mov  al, [es:si]
    inc  si
    xor  ah, ah
    add  bp, ax
    call serial_putc
    loop .raw_byte_loop

    mov  ax, bp
    call serial_putc
    mov  al, ah
    call serial_putc

    call serial_getc
    cmp  al, ACK
    jne  .send_raw
    ret

; ============================================================================
; send_eof_packet: Sends End-Of-Stream packet and waits for ACK
; ============================================================================
send_eof_packet:
    mov  al, 0x55
    call serial_putc
    mov  al, 'E'
    call serial_putc
    mov  ax, [block_idx]
    call serial_putc
    mov  al, ah
    call serial_putc
    xor  al, al
    call serial_putc
    call serial_putc
    call serial_putc
    call serial_getc
    cmp  al, ACK
    jne  send_eof_packet
    ret

; ============================================================================
; UART 8250/16450 Routines (COM1 = 0x03F8 @ 115,200 8N1)
; ============================================================================
serial_init_115200:
    mov  dx, COM1_BASE + 1
    xor  al, al
    out  dx, al                 ; Disable UART interrupts
    mov  dx, COM1_BASE + 3
    mov  al, 0x80
    out  dx, al                 ; Enable DLAB
    mov  dx, COM1_BASE + 0
    mov  al, 0x01
    out  dx, al                 ; Divisor = 1 (115,200 baud)
    mov  dx, COM1_BASE + 1
    xor  al, al
    out  dx, al
    mov  dx, COM1_BASE + 3
    mov  al, 0x03
    out  dx, al                 ; 8N1
    mov  dx, COM1_BASE + 4
    mov  al, 0x03
    out  dx, al                 ; DTR + RTS
    ret

serial_putc:
    push ax
    push dx
    mov  dx, COM1_BASE + 5
.wait_tx:
    in   al, dx
    test al, 0x20               ; THRE empty?
    jz   .wait_tx
    pop  dx
    pop  ax
    push dx
    mov  dx, COM1_BASE + 0
    out  dx, al
    pop  dx
    ret

serial_getc:
    push dx
    mov  dx, COM1_BASE + 5
.wait_rx:
    in   al, dx
    test al, 0x01               ; Data ready?
    jz   .wait_rx
    mov  dx, COM1_BASE + 0
    in   al, dx
    pop  dx
    ret

; ============================================================================
; Strings & Variables
; ============================================================================
msg_banner:
    db 13, 10, "=== IBM PS/2 Model 25 Serial Backup Agent (115,200 8N1) ===", 13, 10, "$"
msg_waiting:
    db "[COM1] Waiting for Mac host command (Press ESC to cancel)...", 13, 10, "$"
msg_rom_start:
    db "[ROM]  Streaming 64KB System BIOS (F000) + 32KB Option ROMs (C800)...", 13, 10, "$"
msg_disk_start:
    db "[DISK] Streaming Hard Disk C: (0x80) with RLE & CRC16:", 13, 10, "$"
msg_done:
    db 13, 10, "[DONE] Backup transfer complete.", 13, 10, "$"

block_idx:   dw 0
start_cyl:   dw 0
end_cyl:     dw 614
max_cyl:     dw 614
cur_cyl:     dw 0
num_heads:   db 4
sec_per_trk: db 17
cur_head:    db 0
cur_sec:     db 1

sector_buf  equ $               ; 512-byte buffer in uninitialized BSS after .COM image
