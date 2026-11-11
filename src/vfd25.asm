; ============================================================================
; vfd25.asm - VFD25: Virtual Floppy Drive (A:) over COM1 for IBM PS/2 Model 25
; Target: 8086 real mode, PC-DOS 3.30 .COM (ORG 0x0100)
; Link  : COM1 (0x03F8) @ 115,200 8N1 (divisor selectable /1../9)
; ============================================================================
; Usage:
;   VFD25        print help and current resident / mounted disk status
;   VFD25 /R     install resident on INT 13h (DL=00h -> COM1) or update in place
;   VFD25 /U     uninstall resident copy and restore INT 13h
;   VFD25 /S     query resident copy + host daemon status
;   /1../9       baud divisor (1 = 115,200  2 = 57,600  3 = 38,400  6 = 19,200)
;
; Coexists cleanly with MON25 /R on the same COM1 port:
;   Before each floppy exchange, VFD25 saves PIC IMR (0x21) and UART IER,
;   masks IRQ4 (bit 4 of 0x21) and clears UART IER so MON25's IRQ4 handler
;   never steals reply bytes. Interrupts stay disabled during each short
;   1-sector serial frame (<45 ms at 115,200 baud), then UART IER and PIC IMR
;   are restored verbatim on exit.
;
; Wire protocol (PS/2 VFD25 <-> Host ps2-vfd):
;   Request:
;     0xA6 | 0x6A | cmd u8 | seq u8 | cyl u8 | head u8 | sec u8 | aux u8
;          | len u16 LE | payload[len] | crc16 LE
;   Reply:
;     0x6A | status u8 | flags u8 | media_seq u8 | cyls u8 | heads u8
;          | spt u8 | drive_type u8 | len u16 LE | payload[len] | crc16 LE
;   CRC-16/XMODEM (poly 0x1021, init 0):
;     - Request CRC covers cmd..payload (8 + len bytes, after 0xA6 0x6A).
;     - Reply CRC covers status..payload (9 + len bytes, after lead 0x6A).
; ============================================================================

BITS 16
CPU 8086
ORG 0x0100

COM_BASE     equ 0x03F8
UART_RBR     equ COM_BASE + 0
UART_IER     equ COM_BASE + 1
UART_IIR     equ COM_BASE + 2
UART_LCR     equ COM_BASE + 3
UART_MCR     equ COM_BASE + 4
UART_LSR     equ COM_BASE + 5
UART_MSR     equ COM_BASE + 6

REQ_SYNC0    equ 0xA6
REQ_SYNC1    equ 0x6A
RSP_SYNC     equ 0x6A

VFD_INFO     equ 0x01
VFD_READ     equ 0x02
VFD_WRITE    equ 0x03
VFD_VERIFY   equ 0x04
VFD_FORMAT   equ 0x05

FL_MOUNTED   equ 0x01
FL_WP        equ 0x02

MAX_ATTEMPTS equ 4
SEC_SIZE     equ 512

entry:
    jmp  near init

; ---- Fixed resident header (kept stable for in-place updates & status) ----
HDR_LAYOUT   equ 1
signature:   db 'VFD25', 0      ; 0x0103
hdr_layout:  db HDR_LAYOUT      ; 0x0109
old13:       dd 0               ; 0x010A  previous INT 13h vector
res_psp:     dw 0               ; 0x010E  PSP segment of resident copy
divisor:     dw 1               ; 0x0110  COM1 baud divisor (1 = 115,200)
vec_int13:   jmp  near int13    ; 0x0112  stable entry jump for INT 13h

; ---- Resident state ----
seq_no:      db 0               ; monotonic packet sequence number
seen_init:   db 0               ; 1 once seen_seq has been synced with host
seen_seq:    db 0               ; last media_seq acknowledged to DOS
last_stat:   db 0               ; last INT 13h AH status for DL=00h
cur_cyls:    db 80              ; cached geometry: cylinders (default 80)
cur_heads:   db 2               ; cached geometry: heads (default 2)
cur_spt:     db 9               ; cached geometry: sectors/track (default 9)
cur_type:    db 3               ; cached CMOS/BIOS drive type (3 = 720K)
cur_flags:   db 0               ; last flags from host (bit0=mounted, bit1=wp)

; Standard 11-byte IBM Diskette Base Parameter Table (returned by AH=08h/17h/18h)
disk_param_tbl:
    db 0xDF                     ; +0  step rate / head unload
    db 0x02                     ; +1  head load / non-DMA
    db 0x25                     ; +2  motor off delay ticks
    db 0x02                     ; +3  bytes/sector code (2 = 512 bytes)
dpt_spt:
    db 9                        ; +4  sectors per track (updated dynamically)
    db 0x1B                     ; +5  gap length
    db 0xFF                     ; +6  data length
    db 0x54                     ; +7  gap length for format
    db 0xF6                     ; +8  format fill byte
    db 0x0F                     ; +9  head settle time (ms)
    db 0x08                     ; +10 motor start time (1/8 s)

; Scratch variables used only while serialized inside INT 13h (DL=00h)
saved_imr:   db 0
saved_ier:   db 0
saved_f:     dw 0
attempts:    db 0
req_pkt:
req_cmd:     db 0
req_seq:     db 0
req_cyl:     db 0
req_head:    db 0
req_sec:     db 0
req_aux:     db 0
req_len:     dw 0
tx_seg:      dw 0
tx_off:      dw 0

rsp_hdr:
rsp_status:  db 0
rsp_flags:   db 0
rsp_mseq:    db 0
rsp_cyls:    db 0
rsp_heads:   db 0
rsp_spt:     db 0
rsp_dtype:   db 0
rsp_len:     dw 0
rsp_crc:     dw 0

; ============================================================================
; INT 13h Handler
; ============================================================================
int13:
    cmp  dl, 0x00
    je   .ours
    jmp  far [cs:old13]

.ours:
    ; Re-enable interrupts briefly like the real BIOS does, while setting up
    ; a stack frame so we can update caller's CF in FLAGS before RETF 2.
    push bp
    mov  bp, sp                 ; [bp+0]=BP, [bp+2]=IP, [bp+4]=CS, [bp+6]=FLAGS
    and  word [bp+6], 0xFFFE    ; default CF = 0

    cmp  ah, 0x00
    je   near fn_reset
    cmp  ah, 0x01
    je   near fn_status
    cmp  ah, 0x02
    je   near fn_read
    cmp  ah, 0x03
    je   near fn_write
    cmp  ah, 0x04
    je   near fn_verify
    cmp  ah, 0x05
    je   near fn_format
    cmp  ah, 0x08
    je   near fn_get_parms
    cmp  ah, 0x15
    je   near fn_dasd_type
    cmp  ah, 0x16
    je   near fn_change_line
    cmp  ah, 0x17
    je   near fn_set_dasd
    cmp  ah, 0x18
    je   near fn_set_media

    ; Unsupported floppy function -> AH=01h (invalid function), CF=1
    mov  ah, 0x01
    jmp  near finish_status

; ---- AH=00h: Reset Disk System ----
fn_reset:
    xor  ah, ah
    jmp  near finish_status

; ---- AH=01h: Get Status of Last Operation ----
fn_status:
    mov  ah, [cs:last_stat]
    test ah, ah
    jz   .ok
    or   word [bp+6], 0x0001
.ok:
    pop  bp
    retf 2

; ---- AH=15h: Get Disk Type (02h = floppy with change-line support) ----
fn_dasd_type:
    mov  ah, 0x02
    xor  cx, cx
    xor  dx, dx
    mov  byte [cs:last_stat], 0
    call set_bda_status_zero
    pop  bp
    retf 2

; ---- AH=16h: Detect Disk Change ----
fn_change_line:
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    push ds
    push es

    push cs
    pop  ds
    push cs
    pop  es
    call query_host_info
    jc   .changed_offline

    test byte [rsp_flags], FL_MOUNTED
    jz   .changed_unmounted

    mov  al, [rsp_mseq]
    cmp  byte [seen_init], 0
    je   .first_time
    cmp  al, [seen_seq]
    jne  .changed_mounted

    ; Same media still present -> AH=00h, CF=0
    pop  es
    pop  ds
    pop  di
    pop  si
    pop  dx
    pop  cx
    pop  bx
    pop  ax
    xor  ah, ah
    jmp  near finish_status

.first_time:
    mov  [seen_seq], al
    mov  byte [seen_init], 1
.changed_mounted:
    mov  [seen_seq], al
    jmp  short .ret_06

.changed_unmounted:
    mov  byte [seen_init], 0
    jmp  short .ret_06

.changed_offline:
    ; Host not answering -> report change line active so DOS doesn't trust cache
    mov  byte [seen_init], 0
.ret_06:
    pop  es
    pop  ds
    pop  di
    pop  si
    pop  dx
    pop  cx
    pop  bx
    pop  ax
    mov  ah, 0x06
    jmp  near finish_status

; ---- AH=08h: Get Drive Parameters ----
fn_get_parms:
    push si
    push ds
    push es
    push bx
    push cx
    push dx

    push cs
    pop  ds
    push cs
    pop  es
    call query_host_info        ; updates cur_cyls/heads/spt/type if host answers

    pop  dx
    pop  cx
    pop  bx
    pop  es
    pop  ds
    pop  si

    xor  ax, ax                 ; AX = 0000h
    xor  bh, bh
    mov  bl, [cs:cur_type]      ; BL = CMOS drive type (1=360K,2=1.2M,3=720K,4=1.44M)
    mov  ch, [cs:cur_cyls]
    dec  ch                     ; CH = max cylinder (cyls - 1)
    mov  cl, [cs:cur_spt]       ; CL = max sector (bits 6..7 = 0)
    mov  dh, [cs:cur_heads]
    dec  dh                     ; DH = max head (heads - 1)
    mov  dl, 0x01               ; DL = number of floppy drives (1)
    push cs
    pop  es
    mov  di, disk_param_tbl     ; ES:DI -> parameter table
    mov  byte [cs:last_stat], 0
    call set_bda_status_zero
    pop  bp
    retf 2

; ---- AH=17h: Set DASD Type for Format ----
fn_set_dasd:
    mov  ah, 0x00
    jmp  near finish_status

; ---- AH=18h: Set Media Type for Format ----
fn_set_media:
    push cs
    pop  es
    mov  di, disk_param_tbl
    xor  ah, ah
    jmp  near finish_status

; ---- AH=02h / 03h / 04h: Read / Write / Verify Sectors ----
fn_read:
    mov  byte [cs:req_cmd], VFD_READ
    jmp  short fn_rwv
fn_write:
    mov  byte [cs:req_cmd], VFD_WRITE
    jmp  short fn_rwv
fn_verify:
    mov  byte [cs:req_cmd], VFD_VERIFY

fn_rwv:
    test al, al
    jnz  .non_zero
    xor  ah, ah
    jmp  near finish_status

.non_zero:
    push bx
    push cx
    push dx
    push si
    push di
    push ds
    push es

    ; Save caller's buffer ES:BX and counts
    mov  si, es                 ; SI = caller ES
    mov  di, bx                 ; DI = current caller BX offset

    push cs
    pop  ds

    xor  bh, bh
    mov  bl, al                 ; BL = remaining sectors, BH = transferred count

    ; Unpack initial CHS: CH = cyl, DH = head, CL bits 0..5 = sec
    mov  [req_cyl], ch
    mov  [req_head], dh
    mov  al, cl
    and  al, 0x3F
    mov  [req_sec], al
    mov  byte [req_aux], 0

.sector_loop:
    mov  word [req_len], 0
    cmp  byte [req_cmd], VFD_WRITE
    jne  .do_req
    mov  word [req_len], SEC_SIZE
    mov  [tx_seg], si
    mov  [tx_off], di

.do_req:
    push bx
    push si
    push di
    push cs
    pop  es
    call vfd_exchange
    pop  di
    pop  si
    pop  bx
    jc   .timeout_err

    ; Check mounted & media change BEFORE trusting status
    test byte [rsp_flags], FL_MOUNTED
    jz   .not_ready

    mov  al, [rsp_mseq]
    cmp  byte [seen_init], 0
    je   .init_seq
    cmp  al, [seen_seq]
    jne  .media_changed
    jmp  short .seq_ok

.init_seq:
    mov  [seen_seq], al
    mov  byte [seen_init], 1

.seq_ok:
    mov  al, [rsp_status]
    test al, al
    jnz  .host_err

    ; If VFD_READ, copy 512 verified bytes from sec_buf to caller SI:DI
    cmp  byte [req_cmd], VFD_READ
    jne  .advance_buf_check
    cmp  word [rsp_len], SEC_SIZE
    jne  .crc_err

    push si
    push di
    mov  es, si
    mov  si, sec_buf
    mov  cx, SEC_SIZE / 2
    cld
    rep  movsw
    pop  di
    pop  si
    add  di, SEC_SIZE
    jmp  short .advance_chs

.advance_buf_check:
    cmp  byte [req_cmd], VFD_WRITE
    jne  .advance_chs
    add  di, SEC_SIZE

.advance_chs:
    inc  bh                     ; 1 more sector transferred
    dec  bl
    jz   .all_done

    ; Advance (cyl, head, sec) using geometry reported in rsp_hdr!
    mov  al, [ req_sec ]
    inc  al
    cmp  al, [ cur_spt ]
    jbe  .store_sec
    mov  al, 1
    mov  ah, [ req_head ]
    inc  ah
    cmp  ah, [ cur_heads ]
    jb   .store_head
    xor  ah, ah
    inc  byte [ req_cyl ]
.store_head:
    mov  [ req_head ], ah
.store_sec:
    mov  [ req_sec ], al
    jmp  .sector_loop

.all_done:
    mov  al, bh                 ; AL = sectors transferred
    xor  ah, ah                 ; AH = 00h (success)
    jmp  short .done_rwv

.media_changed:
    ; Update seen_seq so the immediate DOS retry succeeds cleanly!
    mov  [seen_seq], al
    mov  byte [seen_init], 1
    mov  ah, 0x06               ; Diskette change line active
    mov  al, bh
    jmp  short .done_rwv

.not_ready:
    mov  byte [seen_init], 0
    mov  ah, 0x80               ; Drive not ready / time-out
    mov  al, bh
    jmp  short .done_rwv

.timeout_err:
    mov  ah, 0x80
    mov  al, bh
    jmp  short .done_rwv

.crc_err:
    mov  ah, 0x10               ; Uncorrectable CRC error
    mov  al, bh
    jmp  short .done_rwv

.host_err:
    mov  ah, al                 ; Host BIOS status (03h=WP, 04h=SecNotFound, etc.)
    mov  al, bh

.done_rwv:
    pop  es
    pop  ds
    pop  di
    pop  si
    pop  dx
    pop  cx
    pop  bx
    jmp  near finish_status

; ---- AH=05h: Format Track (CH=cyl, DH=head) ----
fn_format:
    push bx
    push cx
    push dx
    push si
    push di
    push ds
    push es

    push cs
    pop  ds
    push cs
    pop  es

    mov  byte [req_cmd], VFD_FORMAT
    mov  [req_cyl], ch
    mov  [req_head], dh
    mov  byte [req_sec], 1
    mov  [req_aux], al          ; sector count hint
    mov  word [req_len], 0
    call vfd_exchange
    jc   .fmt_timeout

    test byte [rsp_flags], FL_MOUNTED
    jz   .fmt_timeout

    mov  al, [rsp_mseq]
    mov  [seen_seq], al
    mov  byte [seen_init], 1

    mov  ah, [rsp_status]
    jmp  short .fmt_out

.fmt_timeout:
    mov  ah, 0x80
.fmt_out:
    pop  es
    pop  ds
    pop  di
    pop  si
    pop  dx
    pop  cx
    pop  bx
    xor  al, al
    jmp  short finish_status

; ---- Common exit storing AH into last_stat, 0040:0041, and caller's CF ----
finish_status:
    mov  [cs:last_stat], ah
    push ds
    push bx
    mov  bx, 0x0040
    mov  ds, bx
    mov  [0x0041], ah
    pop  bx
    pop  ds
    test ah, ah
    jz   .ok
    or   word [bp+6], 0x0001
.ok:
    pop  bp
    retf 2

set_bda_status_zero:
    push ds
    push bx
    mov  bx, 0x0040
    mov  ds, bx
    mov  byte [0x0041], 0
    pop  bx
    pop  ds
    ret

; ============================================================================
; Host Exchange & UART Coexistence Routines (DS = ES = CS)
; ============================================================================

query_host_info:
    mov  byte [req_cmd], VFD_INFO
    mov  byte [req_cyl], 0
    mov  byte [req_head], 0
    mov  byte [req_sec], 1
    mov  byte [req_aux], 0
    mov  word [req_len], 0
    call vfd_exchange
    ret

; vfd_exchange:
;   Sends req_pkt (+ optional tx_seg:tx_off payload) with a fresh seq_no,
;   retries up to MAX_ATTEMPTS with the SAME seq_no, and populates rsp_hdr
;   (+ sec_buf if rsp_len > 0) and cached geometry.
;   Returns CF=0 on verified reply, CF=1 on link timeout/CRC failure.
vfd_exchange:
    inc  byte [seq_no]
    mov  al, [seq_no]
    mov  [req_seq], al

    ; Acquire COM1 safely alongside MON25:
    ; Save interrupt flag, mask IRQ4 in 8259 PIC, save & zero UART_IER.
    pushf
    pop  word [saved_f]
    cli
    in   al, 0x21
    mov  [saved_imr], al
    or   al, 0x10               ; mask IRQ4 so MON25 never fires during exchange
    out  0x21, al

    mov  dx, UART_IER
    in   al, dx
    mov  [saved_ier], al
    xor  al, al
    out  dx, al                 ; UART interrupts off

    call ensure_uart

    mov  byte [attempts], MAX_ATTEMPTS
.attempt:
    cli
    ; Re-assert IRQ4 mask & UART_IER=0 in case interrupts ran between retries
    in   al, 0x21
    or   al, 0x10
    out  0x21, al
    mov  dx, UART_IER
    xor  al, al
    out  dx, al

    ; Drain any stale byte sitting in RBR
    mov  dx, UART_LSR
    in   al, dx
    test al, 0x01
    jz   .send
    mov  dx, UART_RBR
    in   al, dx

.send:
    call send_request
    call recv_reply
    jnc  .got_reply

    dec  byte [attempts]
    jnz  .attempt

    ; Exhausted retries -> restore COM1 & PIC and return CF=1
    call restore_uart_state
    stc
    ret

.got_reply:
    ; Update cached drive flags & geometry if mounted
    mov  al, [rsp_flags]
    mov  [cur_flags], al
    test al, FL_MOUNTED
    jz   .done_ok
    cmp  byte [rsp_cyls], 0
    je   .done_ok
    mov  al, [rsp_cyls]
    mov  [cur_cyls], al
    mov  al, [rsp_heads]
    mov  [cur_heads], al
    mov  al, [rsp_spt]
    mov  [cur_spt], al
    mov  [dpt_spt], al
    mov  al, [rsp_dtype]
    mov  [cur_type], al

.done_ok:
    call restore_uart_state
    clc
    ret

restore_uart_state:
    cli
    mov  dx, UART_IER
    mov  al, [saved_ier]
    out  dx, al
    ; Restore only bit 4 (IRQ4) of PIC IMR from saved_imr so other IRQs are untouched
    in   al, 0x21
    and  al, 0xEF
    mov  ah, [saved_imr]
    and  ah, 0x10
    or   al, ah
    out  0x21, al
    push word [saved_f]
    popf
    ret

; Ensure COM1 is set to 8N1 at [divisor] with DTR+RTS+OUT2
ensure_uart:
    mov  dx, UART_LCR
    mov  al, 0x80
    out  dx, al
    mov  dx, UART_RBR
    mov  al, [divisor]
    out  dx, al
    mov  dx, UART_IER
    xor  al, al
    out  dx, al
    mov  dx, UART_LCR
    mov  al, 0x03
    out  dx, al
    mov  dx, UART_MCR
    mov  al, 0x0B
    out  dx, al
    ret

; send_request: sends 0xA6, 0x6A, 8-byte req_pkt, optional payload, and CRC-16
send_request:
    mov  al, REQ_SYNC0
    call putc
    mov  al, REQ_SYNC1
    call putc

    xor  bx, bx                 ; BX = running CRC-16/XMODEM
    mov  si, req_pkt
    mov  cx, 8
.hdr_loop:
    lodsb
    call crc_update
    call putc
    loop .hdr_loop

    mov  cx, [req_len]
    jcxz .send_crc
    mov  si, [tx_off]
    push ds
    mov  ds, [tx_seg]
.pay_loop:
    lodsb
    call crc_update
    call putc
    loop .pay_loop
    pop  ds

.send_crc:
    mov  al, bl
    call putc
    mov  al, bh
    call putc
    ret

; recv_reply: waits for RSP_SYNC (0x6A), reads 9-byte rsp_hdr, optional payload
; (<= 512 bytes into sec_buf), and 2-byte CRC-16, then verifies CRC.
; Runs with CLI so no byte is ever dropped at 115,200 baud.
recv_reply:
    ; Wait up to ~0.35 s for lead RSP_SYNC (outer loop 2 * 65536 polls)
    mov  si, 2
.sync_outer:
    xor  bx, bx
    mov  dx, UART_LSR
.sync_wait:
    in   al, dx
    test al, 0x01
    jnz  .check_sync
    dec  bx
    jnz  .sync_wait
    dec  si
    jnz  .sync_outer
    stc
    ret

.check_sync:
    mov  dx, UART_RBR
    in   al, dx
    cmp  al, RSP_SYNC
    jne  .sync_retry
    jmp  short .read_hdr
.sync_retry:
    mov  dx, UART_LSR
    jmp  short .sync_wait

.read_hdr:
    mov  di, rsp_hdr
    mov  cx, 9
    call recv_n
    jc   .fail

    mov  cx, [rsp_len]
    cmp  cx, SEC_SIZE
    ja   .fail
    jcxz .read_crc

    mov  di, sec_buf
    call recv_n
    jc   .fail

.read_crc:
    mov  di, rsp_crc
    mov  cx, 2
    call recv_n
    jc   .fail

    ; Compute CRC-16 over rsp_hdr (9 bytes) + sec_buf (rsp_len bytes)
    xor  bx, bx
    mov  si, rsp_hdr
    mov  cx, 9
.crc_hdr:
    lodsb
    call crc_update
    loop .crc_hdr

    mov  cx, [rsp_len]
    jcxz .check_crc
    mov  si, sec_buf
.crc_pay:
    lodsb
    call crc_update
    loop .crc_pay

.check_crc:
    cmp  bx, [rsp_crc]
    jne  .fail
    clc
    ret

.fail:
    stc
    ret

; putc: transmit AL over COM1 with bounded wait so offline port never hangs
putc:
    push dx
    push cx
    push ax
    mov  dx, UART_LSR
    xor  cx, cx
.wait:
    in   al, dx
    test al, 0x20
    jnz  .rdy
    loop .wait
.rdy:
    pop  ax
    mov  dx, UART_RBR
    out  dx, al
    pop  cx
    pop  dx
    ret

; recv_n: receive CX bytes into ES:DI with interrupts off (~0.28 s max per byte)
recv_n:
    mov  dx, UART_LSR
.next:
    xor  bx, bx
.wait:
    in   al, dx
    test al, 0x01
    jnz  .got
    dec  bx
    jnz  .wait
    stc
    ret
.got:
    mov  dl, UART_RBR & 0xFF
    in   al, dx
    stosb
    mov  dl, UART_LSR & 0xFF
    loop .next
    clc
    ret

; crc_update: fold AL into CRC-16/XMODEM in BX. Preserves AX and CX.
crc_update:
    push cx
    xor  bh, al
    mov  cx, 8
.bit:
    shl  bx, 1
    jnc  .skip
    xor  bx, 0x1021
.skip:
    loop .bit
    pop  cx
    ret

; Finalize TSR installation from inside resident code (since sec_buf overlays init)
finish_install:
    mov  dx, vec_int13
    mov  ax, 0x2513
    int  0x21
    mov  dx, RES_PARAS
    mov  ax, 0x3100
    int  0x21

; ============================================================================
; End of resident code. The 512-byte sector buffer overlays init code!
; ============================================================================
align 2
bss:
sec_buf      equ bss
resident_end equ sec_buf + SEC_SIZE
RES_PARAS    equ (resident_end - $$ + 0x100 + 15) / 16

; ============================================================================
; Transient Initialization / CLI (/R, /U, /S, /1../9)
; ============================================================================
init:
    cld
    mov  [res_psp], cs
    push cs
    pop  ds
    push cs
    pop  es

    mov  si, 0x0081
    xor  bp, bp                 ; 0 = help+status, 1 = /R, 2 = /U, 3 = /S
.parse:
    lodsb
    cmp  al, 0x0D
    je   .parsed
    cmp  al, '/'
    je   .opt
    cmp  al, '-'
    je   .opt
    jmp  .parse
.opt:
    lodsb
    cmp  al, 0x0D
    je   .parsed
    cmp  al, '1'
    jb   .letter
    cmp  al, '9'
    ja   .letter
    sub  al, '0'
    xor  ah, ah
    mov  [divisor], ax
    mov  byte [div_set], 1
    jmp  .parse
.letter:
    and  al, 0xDF
    cmp  al, 'R'
    jne  .not_r
    mov  bp, 1
    jmp  .parse
.not_r:
    cmp  al, 'U'
    jne  .not_u
    mov  bp, 2
    jmp  .parse
.not_u:
    cmp  al, 'S'
    jne  .parse
    mov  bp, 3
    jmp  .parse

.parsed:
    call find_resident          ; CF=0 -> ES = resident segment
    pushf

    cmp  bp, 1
    je   near do_install
    cmp  bp, 2
    je   near do_uninstall
    cmp  bp, 3
    je   near do_status

    ; No mode switch: print banner/help + status
    mov  dx, msg_help
    mov  ah, 0x09
    int  0x21
    jmp  short do_status

do_status:
    popf
    jc   .not_res
    mov  [tmp_seg], es
    push cs
    pop  es
    mov  dx, msg_st_res
    mov  ah, 0x09
    int  0x21

    ; Query host using resident copy's divisor if user didn't pass /1../9
    cmp  byte [div_set], 0
    jne  .probe_host
    push es
    mov  es, [tmp_seg]
    mov  ax, [es:divisor]
    mov  [divisor], ax
    pop  es
    jmp  short .probe_host

.not_res:
    push cs
    pop  es
    mov  dx, msg_st_notres
    mov  ah, 0x09
    int  0x21

.probe_host:
    ; Caution: query_host_info uses sec_buf only if rsp_len > 0 (VFD_INFO has len=0!)
    call query_host_info
    jc   .offline
    test byte [rsp_flags], FL_MOUNTED
    jz   .empty
    mov  dx, msg_st_mounted
    mov  ah, 0x09
    int  0x21
    xor  ah, ah
    mov  al, [rsp_cyls]
    call print_u16
    mov  dl, '/'
    call putch_dos
    xor  ah, ah
    mov  al, [rsp_heads]
    call print_u16
    mov  dl, '/'
    call putch_dos
    xor  ah, ah
    mov  al, [rsp_spt]
    call print_u16
    test byte [rsp_flags], FL_WP
    jz   .nl
    mov  dx, msg_st_ro
    mov  ah, 0x09
    int  0x21
.nl:
    mov  dx, msg_crlf
    mov  ah, 0x09
    int  0x21
    mov  ax, 0x4C00
    int  0x21

.empty:
    mov  dx, msg_st_empty
    mov  ah, 0x09
    int  0x21
    mov  ax, 0x4C00
    int  0x21

.offline:
    mov  dx, msg_st_offline
    mov  ah, 0x09
    int  0x21
    mov  ax, 0x4C00
    int  0x21

do_uninstall:
    popf
    jnc  .remove
    mov  dx, msg_none
    mov  ah, 0x09
    int  0x21
    mov  ax, 0x4C01
    int  0x21
.remove:
    ; ES = resident segment; verify INT 13h still points to ES
    mov  [tmp_seg], es
    mov  ax, 0x3513
    int  0x21
    mov  ax, es
    cmp  ax, [tmp_seg]
    jne  .chained

    mov  es, [tmp_seg]
    push ds
    lds  dx, [es:old13]
    mov  ax, 0x2513
    int  0x21
    pop  ds

    mov  es, [es:res_psp]
    mov  ah, 0x49
    int  0x21

    mov  dx, msg_removed
    mov  ah, 0x09
    int  0x21
    mov  ax, 0x4C00
    int  0x21

.chained:
    mov  dx, msg_chained
    mov  ah, 0x09
    int  0x21
    mov  ax, 0x4C01
    int  0x21

do_install:
    popf
    jc   .fresh
    ; Resident copy found in ES -> update in place if block fits
    cmp  byte [es:hdr_layout], HDR_LAYOUT
    jne  .fresh_fail
    mov  bx, es
    dec  bx
    mov  es, bx
    mov  ax, [es:0x0003]
    inc  bx
    mov  es, bx
    cmp  ax, RES_PARAS
    jb   .fresh_fail

    ; Inherit old13 and res_psp, copy resident code+data in place
    cli
    mov  ax, [es:old13]
    mov  [old13], ax
    mov  ax, [es:old13+2]
    mov  [old13+2], ax
    mov  ax, [es:res_psp]
    mov  [res_psp], ax
    mov  si, 0x0100
    mov  di, 0x0100
    mov  cx, bss - $$
    rep  movsb
    sti

    call enable_bda_floppy
    call init_port_preserve_ier
    push cs
    pop  es
    mov  dx, msg_updated
    mov  ah, 0x09
    int  0x21
    mov  ax, 0x4C00
    int  0x21

.fresh_fail:
    mov  dx, msg_chained
    mov  ah, 0x09
    int  0x21
    mov  ax, 0x4C01
    int  0x21

.fresh:
    ; Free environment block
    mov  es, [0x002C]
    mov  ah, 0x49
    int  0x21

    ; Save old INT 13h vector
    mov  ax, 0x3513
    int  0x21
    mov  [old13], bx
    mov  [old13+2], es
    push cs
    pop  es

    call enable_bda_floppy
    call init_port_preserve_ier

    ; Sync initial host geometry if daemon is already up (non-fatal if offline)
    call query_host_info
    jc   .print_res
    test byte [rsp_flags], FL_MOUNTED
    jz   .print_res
    mov  al, [rsp_mseq]
    mov  [seen_seq], al
    mov  byte [seen_init], 1
    mov  al, [rsp_cyls]
    mov  [cur_cyls], al
    mov  al, [rsp_heads]
    mov  [cur_heads], al
    mov  al, [rsp_spt]
    mov  [cur_spt], al
    mov  [dpt_spt], al
    mov  al, [rsp_dtype]
    mov  [cur_type], al

.print_res:
    mov  dx, msg_resident
    mov  ah, 0x09
    int  0x21
    jmp  finish_install

; Ensure BIOS Equipment Word (0040:0010) bit 0 = 1 (boot/floppy drive present)
; and set PC-DOS 3.30 IBMBIO BDS change-line bit (0x02) on Drive A: if needed
; (so 86Box / XT BIOSes without boot-time AH=15h change-line support still query
; INT 13h AH=16h on every disk access, matching the physical PS/2 Model 25!).
enable_bda_floppy:
    push ds
    push es
    push bx
    mov  ax, 0x0040
    mov  es, ax
    or   byte [es:0x0010], 0x01
    ; Check PC-DOS 3.30 IBMBIO BDS head pointer at 0070:024C
    mov  ax, 0x0070
    mov  ds, ax
    cmp  word [0x024E], 0x0070
    jne  .done
    mov  bx, [0x024C]
    cmp  byte [bx+0x04], 0x00   ; physical drive 0 (A:)
    jne  .done
    cmp  byte [bx+0x05], 0x00   ; logical drive 0 (A:)
    jne  .done
    cmp  word [bx+0x06], 512    ; bytes/sector == 512 sanity check
    jne  .done
    or   byte [bx+0x29], 0x02   ; set has_changeline (AH=16h) flag!
.done:
    pop  bx
    pop  es
    pop  ds
    ret

; Initialize COM1 baud/8N1 while preserving UART_IER (so MON25 stays armed!)
init_port_preserve_ier:
    pushf
    cli
    mov  dx, UART_IER
    in   al, dx
    push ax
    call ensure_uart
    pop  ax
    mov  dx, UART_IER
    out  dx, al
    popf
    ret

; find_resident: CF=0 and ES=segment if VFD25 owns INT 13h
find_resident:
    mov  ax, 0x3513
    int  0x21
    mov  si, signature
    mov  di, signature
    mov  cx, 6
    repe cmpsb
    je   .found
    push cs
    pop  es
    stc
    ret
.found:
    clc
    ret

putch_dos:
    mov  ah, 0x02
    int  0x21
    ret

; Print AX in unsigned decimal via DOS INT 21h AH=02h
print_u16:
    push ax
    push bx
    push cx
    push dx
    mov  bx, 10
    xor  cx, cx
.div:
    xor  dx, dx
    div  bx
    push dx
    inc  cx
    test ax, ax
    jnz  .div
.out:
    pop  dx
    add  dl, '0'
    mov  ah, 0x02
    int  0x21
    loop .out
    pop  dx
    pop  cx
    pop  bx
    pop  ax
    ret

div_set:        db 0
tmp_seg:        dw 0

msg_help:
    db "VFD25 1.0 - Virtual Floppy Drive (A:) over COM1", 13, 10
    db "Usage: VFD25 [/R] [/U] [/S] [/1../9]", 13, 10, "$"
msg_resident:   db "VFD25 1.0 resident on INT 13h (A: -> COM1).", 13, 10, "$"
msg_updated:    db "VFD25 1.0 updated in place on INT 13h.", 13, 10, "$"
msg_removed:    db "VFD25 removed.", 13, 10, "$"
msg_none:       db "VFD25 is not resident.", 13, 10, "$"
msg_chained:    db "VFD25: INT 13h was hooked after install; cannot remove.", 13, 10, "$"
msg_st_res:     db "Driver : resident on INT 13h", 13, 10, "$"
msg_st_notres:  db "Driver : not resident", 13, 10, "$"
msg_st_mounted: db "Host A:: mounted, C/H/S = $"
msg_st_ro:      db " (read-only)$"
msg_st_empty:   db "Host A:: daemon online, no disk mounted", 13, 10, "$"
msg_st_offline: db "Host A:: offline (start ps2-vfd serve on host)", 13, 10, "$"
msg_crlf:       db 13, 10, "$"
