; ============================================================================
; mon25.asm - MON25: serial monitor for the IBM PS/2 Model 25 (8525-004)
; Target: 8086 real mode, PC-DOS 3.30 .COM (ORG 0x0100)
; Link  : COM1 (0x03F8, IRQ4) @ 115,200 8N1 (divisor selectable, see below)
; Spec  : docs/ps2-mcp-plan.md
; ============================================================================
; Usage:
;   MON25        foreground: poll COM1 until Esc is pressed
;   MON25 /R     resident: stay in memory and answer from the COM1 interrupt
;                (replaces an already-resident copy, so it doubles as "update")
;   MON25 /U     remove the resident copy
;   /1../9       baud divisor (1 = 115,200  2 = 57,600  3 = 38,400  6 = 19,200)
;
; The resident copy owns COM1. Once a second it puts the port back the way it
; needs it, so a program that reprograms COM1 costs the link a second at most,
; and a program that wants COM1 for itself needs MON25 /U first.
;
; Wire protocol (host is always the initiator; the monitor never talks first):
;   host -> PS/2   0xA5 (attention)
;   PS/2 -> host   0x5A (ready; interrupts are now off, receiver is polling)
;   host -> PS/2   cmd u8 | seq u8 | len u16 | payload[len <= 512] | crc16
;   PS/2 -> host   0x55 | status u8 | seq u8 | len u16 | payload[len <= 4096] | crc16
;   crc16 = CRC-16/XMODEM (poly 0x1021, init 0) over everything between the
;   lead byte and the crc itself. Multi-byte fields are little-endian.
;
; Commands (payload layouts):
;   01 INFO  -                                   -> 28-byte info block
;   02 PEEK  off u16, seg u16, len u16           -> len bytes
;   03 POKE  off u16, seg u16, data...           -> -
;   04 IN    port u16, count u8 (<= 64)          -> count bytes (same port)
;   05 OUT   port u16, data...                   -> - (all to the same port)
;   06 INT   intno u8, flags u8, AX BX CX DX SI DI BP DS ES
;                                                -> AX BX CX DX SI DI BP DS ES FLAGS
;   07 CALL  (unused) u8, flags u8, 9 regs as above, off u16, seg u16
;                                                -> same as INT (callee ends in RETF)
;   08 KEYS  (ascii u8, scancode u8) pairs       -> count accepted u8
;   09 ABORT -                                   -> - (resident mode only)
;            Terminates the program that was interrupted, as if it had called
;            DOS exit with code 255. Refused with BUSY while DOS or another
;            interrupt handler is active. The way out of a hung program.
;   INT/CALL flags bit 0: the call needs DOS. In resident mode it is then run
;   only when DOS is safe to enter (InDOS clear, or from the DOS idle hook);
;   if that does not happen within ~2 s the reply is status BUSY.
;
; A repeated (cmd, seq) for a state-changing command returns the cached reply
; without running it again, so the host can retry safely.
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

ATTN         equ 0xA5
RDY          equ 0x5A
SYNC         equ 0x55

ST_OK        equ 0
ST_BAD_FRAME equ 1
ST_BAD_CMD   equ 2
ST_BUSY      equ 3

CMD_INFO     equ 1
CMD_PEEK     equ 2
CMD_POKE     equ 3
CMD_IN       equ 4
CMD_OUT      equ 5
CMD_INT      equ 6
CMD_CALL     equ 7
CMD_KEYS     equ 8
CMD_ABORT    equ 9
CMD_COUNT    equ 9

VER_MAJOR    equ 1
VER_MINOR    equ 0

MAX_RX       equ 512            ; largest host->PS/2 payload (keeps IRQs off < 1 timer tick)
MAX_TX       equ 4096           ; largest PS/2->host payload
RSP_MAX      equ 64             ; small-reply buffer (cached for retries)
STACK_SIZE   equ 1024           ; BIOS disk calls and nested interrupts run on it
SCRATCH_LEN  equ 4608           ; host-owned staging area (helper code + 4 KB data)
BUSY_TICKS   equ 36             ; ~2 s of timer ticks before a deferred call gives up
WATCHDOG_TICKS equ 18           ; ~1 s between checks that COM1 is still ours

entry:
    jmp  near init

; ---- Fixed header: later versions rely on these offsets to take over ----
HDR_LAYOUT   equ 2
signature:   db 'MON25', 0      ; 0x0103
hdr_layout:  db HDR_LAYOUT      ; 0x0109
mode:        db 0               ; 0x010A  0 = foreground, 1 = resident
old0c:       dd 0               ; 0x010B  previous IRQ4 vector
old28:       dd 0               ; 0x010F  previous DOS idle vector
old08:       dd 0               ; 0x0113  previous timer vector
res_psp:     dw 0               ; 0x0117  PSP segment of the resident copy
old_imr:     db 0               ; 0x0119  interrupt mask register before install
; The interrupt vectors point at these three jumps, never at the handlers
; themselves. A newer version copied over this one keeps the same three
; addresses, so it can replace the running copy even after another resident
; program (SideKick, say) has hooked the same interrupts and chains to us.
vec_irq4:    jmp  near irq4     ; 0x011A
vec_int28:   jmp  near int28    ; 0x011D
vec_int08:   jmp  near int08    ; 0x0120

; ---- State ----
idle_count:    dw 0             ; incremented on every DOS idle call (INT 28h)
indos_ptr:     dd 0
dos_ver:       dw 0             ; low = major, high = minor
divisor:       dw 1
busy:          db 0             ; monitor is running on its private stack
pending:       db 0             ; a verified frame is waiting for a DOS-safe moment
pending_ticks: db 0
wd_ticks:      db 0
dos_ok:        db 0             ; current context was entered at a DOS-safe moment
force_busy:    db 0             ; deferred frame timed out: answer BUSY
frame_ok:      db 0
last_valid:    db 0
last_cmd:      db 0             ; last_cmd/last_seq mirror rxhdr[0..1]
last_seq:      db 0
last_status:   db 0
exec_kind:     db 0             ; 0 = INT, 1 = far CALL
rsp_len:       dw 0
tx_off:        dw 0
tx_seg:        dw 0
int_ss:        dw 0
int_sp:        dw 0
exec_sp:       dw 0
call_ptr:      dd 0
old24:         dd 0

cmd_table:
    dw cmd_info, cmd_peek, cmd_poke, cmd_in, cmd_out, cmd_int, cmd_call, cmd_keys
    dw cmd_abort

; ----------------------------------------------------------------------------
; Stack switch used by every interrupt-time entry. Caller has saved AX and DX.
; ----------------------------------------------------------------------------
%macro ENTER_MON 0
    push ds
    mov  ax, cs
    mov  ds, ax
    mov  [int_ss], ss
    mov  [int_sp], sp
    mov  ss, ax
    mov  sp, stack_top
    push bx
    push cx
    push si
    push di
    push bp
    push es
    mov  es, ax
    cld
    mov  dx, UART_IER
    xor  al, al
    out  dx, al                 ; no UART interrupts while we are working
%endmacro

%macro LEAVE_MON 0
    mov  dx, UART_IER
    mov  al, 0x01
    out  dx, al                 ; received-data interrupt back on
    pop  es
    pop  bp
    pop  di
    pop  si
    pop  cx
    pop  bx
    mov  ss, [int_ss]
    mov  sp, [int_sp]
    pop  ds
%endmacro

; ----------------------------------------------------------------------------
; IRQ4: a byte arrived on COM1. Only the attention byte starts anything.
; ----------------------------------------------------------------------------
irq4:
    push ax
    push dx
    mov  dx, UART_LSR
    in   al, dx
    test al, 0x01
    jz   .eoi
    mov  dx, UART_RBR
    in   al, dx
    cmp  al, ATTN
    jne  .eoi
    cmp  byte [cs:busy], 0
    jne  .eoi
    mov  byte [cs:busy], 1
    mov  byte [cs:pending], 0
    ENTER_MON
    call recv_frame             ; interrupts are still off here
    mov  al, 0x20
    out  0x20, al               ; end of interrupt
    sti
    call process_frame
    cli
    LEAVE_MON
    mov  byte [cs:busy], 0
    pop  dx
    pop  ax
    iret
.eoi:
    mov  al, 0x20
    out  0x20, al
    pop  dx
    pop  ax
    iret

; ----------------------------------------------------------------------------
; INT 28h: DOS is idle (waiting for console input). Safe moment for DOS calls.
; ----------------------------------------------------------------------------
int28:
    pushf
    call far [cs:old28]
    inc  word [cs:idle_count]
    cmp  byte [cs:pending], 0
    je   .out
    cmp  byte [cs:busy], 0
    jne  .out
    call run_pending
.out:
    iret

; ----------------------------------------------------------------------------
; INT 08h: timer tick. Runs a deferred frame once DOS is free, or times it
; out; otherwise keeps an eye on the UART.
; ----------------------------------------------------------------------------
int08:
    pushf
    call far [cs:old08]
    cmp  byte [cs:busy], 0
    jne  .out
    cmp  byte [cs:pending], 0
    jne  .deferred
    inc  byte [cs:wd_ticks]
    cmp  byte [cs:wd_ticks], WATCHDOG_TICKS
    jb   .out
    mov  byte [cs:wd_ticks], 0
    call watchdog
.out:
    iret
.deferred:
    push ds
    push bx
    lds  bx, [cs:indos_ptr]
    cmp  byte [bx], 0           ; InDOS
    jne  .wait
    cmp  byte [bx-1], 0         ; critical-error flag (DOS 3.1+)
    jne  .wait
    pop  bx
    pop  ds
    call run_pending
    iret
.wait:
    pop  bx
    pop  ds
    inc  byte [cs:pending_ticks]
    cmp  byte [cs:pending_ticks], BUSY_TICKS
    jb   .out
    mov  byte [cs:force_busy], 1
    call run_pending
    iret

; watchdog: about once a second, make sure COM1 is still set up for us. A
; program that reprograms the port (or masks its interrupt) would otherwise
; cut the link for good, with nobody at the keyboard to restore it.
; Entered with interrupts off.
watchdog:
    push ax
    push dx
    mov  dx, UART_LCR
    in   al, dx
    cmp  al, 0x03
    jne  .restore
    mov  al, 0x83
    out  dx, al                 ; peek at the divisor latch
    mov  dx, UART_IER
    in   al, dx
    mov  ah, al
    mov  dx, UART_RBR
    in   al, dx
    push ax
    mov  dx, UART_LCR
    mov  al, 0x03
    out  dx, al
    pop  ax
    cmp  ax, [cs:divisor]
    jne  .restore
    mov  dx, UART_MCR
    in   al, dx
    and  al, 0x0B
    cmp  al, 0x0B
    jne  .restore
    mov  dx, UART_IER
    in   al, dx
    cmp  al, 0x01
    jne  .restore
    in   al, 0x21
    test al, 0x10
    jz   .ok
.restore:
    push ds
    push cs
    pop  ds
    call uart_init
    pop  ds
    mov  dx, UART_IER
    mov  al, 0x01
    out  dx, al
    in   al, 0x21
    and  al, 0xEF
    out  0x21, al
.ok:
    pop  dx
    pop  ax
    ret

; Runs the deferred frame. Entered with interrupts off.
run_pending:
    mov  byte [cs:busy], 1
    push ax
    push dx
    ENTER_MON
    mov  byte [pending], 0
    mov  byte [dos_ok], 1
    sti
    call process_frame
    cli
    mov  byte [dos_ok], 0
    LEAVE_MON
    pop  dx
    pop  ax
    mov  byte [cs:busy], 0
    ret

; ----------------------------------------------------------------------------
; Foreground mode main loop.
; ----------------------------------------------------------------------------
fg_loop:
    mov  ah, 0x01
    int  0x16
    jz   .poll
    xor  ah, ah
    int  0x16
    cmp  al, 0x1B
    je   .exit
.poll:
    mov  dx, UART_LSR
    in   al, dx
    test al, 0x01
    jz   fg_loop
    mov  dx, UART_RBR
    in   al, dx
    cmp  al, ATTN
    jne  fg_loop
    cli
    call recv_frame
    sti
    call process_frame
    jmp  fg_loop
.exit:
    mov  ax, 0x4C00
    int  0x21

; ----------------------------------------------------------------------------
; Last step of a resident install. Lives in the resident part because the
; install code below is overwritten by the buffers once frames start arriving.
; ----------------------------------------------------------------------------
finish_install:
    mov  dx, vec_irq4
    mov  ax, 0x250C
    int  0x21
    mov  dx, vec_int28
    mov  ax, 0x2528
    int  0x21
    mov  dx, vec_int08
    mov  ax, 0x2508
    int  0x21
    call uart_init
    cli
    mov  dx, UART_IER
    mov  al, 0x01
    out  dx, al
    in   al, 0x21
    and  al, 0xEF               ; unmask IRQ4
    out  0x21, al
    sti
    mov  dx, RES_PARAS
    mov  ax, 0x3100
    int  0x21                   ; terminate and stay resident

; 8N1 at the selected divisor, DTR + RTS + OUT2, interrupts off, flags cleared.
uart_init:
    mov  dx, UART_IER
    xor  al, al
    out  dx, al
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
    mov  dx, UART_RBR
    in   al, dx
    mov  dx, UART_LSR
    in   al, dx
    mov  dx, UART_IIR
    in   al, dx
    mov  dx, UART_MSR
    in   al, dx
    ret

; ----------------------------------------------------------------------------
; Serial primitives
; ----------------------------------------------------------------------------
; putc: send AL. Preserves every register.
putc:
    push dx
    push ax
    mov  dx, UART_LSR
.wait:
    in   al, dx
    test al, 0x20
    jz   .wait
    pop  ax
    mov  dx, UART_RBR
    out  dx, al
    pop  dx
    ret

; recv_n: receive CX bytes to ES:DI with interrupts off. CF set on timeout.
; The inner loop is ~35 clocks, so 65536 turns is about 0.28 s at 8 MHz.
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

; recv_frame: answer the attention byte and pull in one frame.
recv_frame:
    mov  byte [frame_ok], 0
    mov  al, RDY
    call putc
    mov  di, rxhdr
    mov  cx, 4
    call recv_n
    jc   .ret
    mov  cx, [rxhdr+2]
    cmp  cx, MAX_RX
    ja   .ret
    add  cx, 2
    call recv_n
    jc   .ret
    mov  byte [frame_ok], 1
.ret:
    ret

; crc_update: fold AL into the CRC in BX. Preserves AX and CX.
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

; send_response: AL = status, CX = payload length, payload at [tx_seg]:[tx_off].
send_response:
    push ax
    mov  al, SYNC
    call putc
    pop  ax
    xor  bx, bx
    call crc_update
    call putc
    mov  al, [rxhdr+1]
    call crc_update
    call putc
    mov  al, cl
    call crc_update
    call putc
    mov  al, ch
    call crc_update
    call putc
    jcxz .crc
    mov  si, [tx_off]
    push ds
    mov  ds, [tx_seg]
.byte:
    lodsb
    call crc_update
    call putc
    loop .byte
    pop  ds
.crc:
    mov  al, bl
    call putc
    mov  al, bh
    call putc
    ret

; ----------------------------------------------------------------------------
; process_frame: verify, de-duplicate, gate on DOS, dispatch, reply.
; Runs with interrupts on, DS = ES = CS.
; ----------------------------------------------------------------------------
process_frame:
    cmp  byte [frame_ok], 0
    je   .bad_frame
    mov  si, rxhdr
    mov  cx, [rxhdr+2]
    add  cx, 4
    xor  bx, bx
.crc:
    lodsb
    call crc_update
    loop .crc
    cmp  bx, [si]
    jne  .bad_frame

    cmp  byte [force_busy], 0
    jne  .busy

    mov  ax, [rxhdr]            ; AL = cmd, AH = seq
    cmp  byte [last_valid], 0
    je   .fresh
    cmp  ax, [last_cmd]
    jne  .fresh
    cmp  al, CMD_POKE           ; INFO and PEEK are simply run again
    jb   .fresh
    mov  al, [last_status]
    mov  cx, [rsp_len]
    jmp  send_response          ; replay the cached reply

.fresh:
    cmp  byte [mode], 0
    je   .dispatch
    cmp  byte [dos_ok], 0
    jne  .dispatch
    cmp  al, CMD_INT
    je   .gate
    cmp  al, CMD_CALL
    jne  .dispatch
.gate:
    test byte [rxbuf+1], 0x01
    jz   .dispatch
    push ds
    lds  bx, [indos_ptr]
    mov  al, [bx]
    or   al, [bx-1]
    pop  ds
    jz   .dispatch
    mov  byte [pending_ticks], 0
    mov  byte [pending], 1      ; int28 or int08 will pick it up
    ret

.dispatch:
    mov  word [rsp_len], 0
    mov  word [tx_off], rspbuf
    mov  [tx_seg], cs
    mov  al, [rxhdr]
    dec  al
    cmp  al, CMD_COUNT
    jae  .bad_cmd
    xor  ah, ah
    shl  ax, 1
    mov  bx, ax
    call [cmd_table+bx]         ; returns AL = status
    mov  [last_status], al
    mov  bx, [rxhdr]
    mov  [last_cmd], bx
    mov  byte [last_valid], 1
    mov  cx, [rsp_len]
    jmp  send_response

.busy:
    mov  byte [force_busy], 0
    mov  al, ST_BUSY
    jmp  short .err
.bad_cmd:
    mov  al, ST_BAD_CMD
    jmp  short .err
.bad_frame:
    mov  al, ST_BAD_FRAME
.err:
    xor  cx, cx
    jmp  send_response

; ----------------------------------------------------------------------------
; Command handlers. Return AL = status; reply is rspbuf[0..rsp_len) unless
; the handler repoints tx_seg:tx_off.
; ----------------------------------------------------------------------------
cmd_info:
    mov  di, rspbuf
    mov  ax, VER_MAJOR | (VER_MINOR << 8)
    stosw                       ; +0  version major, minor
    mov  al, [mode]
    stosb                       ; +2  mode
    xor  al, al
    stosb                       ; +3  reserved
    mov  ax, cs
    stosw                       ; +4  monitor segment
    mov  ax, scratch
    stosw                       ; +6  scratch offset
    mov  ax, SCRATCH_LEN
    stosw                       ; +8  scratch length
    mov  ax, [dos_ver]
    stosw                       ; +10 DOS major, minor
    mov  ax, [indos_ptr]
    stosw                       ; +12 InDOS offset
    mov  ax, [indos_ptr+2]
    stosw                       ; +14 InDOS segment
    push ds
    mov  ax, 0x0040
    mov  ds, ax
    mov  al, [0x0049]
    pop  ds
    stosb                       ; +16 BIOS video mode
    push ds
    lds  bx, [indos_ptr]
    mov  al, [bx]
    pop  ds
    stosb                       ; +17 InDOS right now
    mov  ax, MAX_RX
    stosw                       ; +18
    mov  ax, MAX_TX
    stosw                       ; +20
    mov  ax, resident_end
    stosw                       ; +22 end of the monitor image (offset)
    mov  ax, [idle_count]
    stosw                       ; +24 DOS idle counter
    mov  ax, [divisor]
    stosw                       ; +26 baud divisor
    mov  word [rsp_len], 28
    xor  al, al
    ret

cmd_peek:
    cmp  word [rxhdr+2], 6
    jne  bad_cmd
    mov  ax, [rxbuf+4]
    cmp  ax, MAX_TX
    ja   bad_cmd
    mov  [rsp_len], ax
    mov  ax, [rxbuf]
    mov  [tx_off], ax
    mov  ax, [rxbuf+2]
    mov  [tx_seg], ax
    xor  al, al
    ret

cmd_poke:
    mov  cx, [rxhdr+2]
    sub  cx, 4
    jb   bad_cmd
    les  di, [rxbuf]
    mov  si, rxbuf+4
    rep  movsb
    push ds
    pop  es
    xor  al, al
    ret

cmd_in:
    cmp  word [rxhdr+2], 3
    jne  bad_cmd
    mov  dx, [rxbuf]
    mov  cl, [rxbuf+2]
    xor  ch, ch
    cmp  cx, RSP_MAX
    ja   bad_cmd
    mov  [rsp_len], cx
    mov  di, rspbuf
    jcxz .done
.next:
    in   al, dx
    stosb
    loop .next
.done:
    xor  al, al
    ret

cmd_out:
    mov  cx, [rxhdr+2]
    sub  cx, 2
    jb   bad_cmd
    mov  dx, [rxbuf]
    mov  si, rxbuf+2
    jcxz .done
.next:
    lodsb
    out  dx, al
    loop .next
.done:
    xor  al, al
    ret

bad_cmd:
    mov  al, ST_BAD_CMD
    ret

cmd_int:
    cmp  word [rxhdr+2], 20
    jb   bad_cmd
    mov  al, [rxbuf]
    mov  [exec_regs.int_no], al
    mov  byte [exec_kind], 0
    jmp  short exec_regs

cmd_call:
    cmp  word [rxhdr+2], 24
    jb   bad_cmd
    mov  ax, [rxbuf+20]
    mov  [call_ptr], ax
    mov  ax, [rxbuf+22]
    mov  [call_ptr+2], ax
    mov  byte [exec_kind], 1
    ; fall through

; Load the nine registers from the frame, run the INT or far CALL, capture
; the registers and flags afterwards.
exec_regs:
    test byte [rxbuf+1], 0x01
    jz   .go
    call hook24
.go:
    push bp
    mov  [exec_sp], sp
    mov  ax, [rxbuf+2]
    mov  bx, [rxbuf+4]
    mov  cx, [rxbuf+6]
    mov  dx, [rxbuf+8]
    mov  si, [rxbuf+10]
    mov  di, [rxbuf+12]
    mov  bp, [rxbuf+14]
    mov  es, [rxbuf+18]
    cmp  byte [exec_kind], 0
    mov  ds, [rxbuf+16]         ; MOV leaves the flags alone
    jne  .far
    db   0xCD                   ; INT imm8, number patched by cmd_int
.int_no:
    db   0x03
    jmp  short .back
.far:
    call far [cs:call_ptr]
.back:
    pushf
    pop  word [cs:rspbuf+18]
    mov  [cs:rspbuf+14], ds
    mov  [cs:rspbuf+16], es
    mov  [cs:rspbuf+0], ax
    cli
    mov  ax, cs
    mov  ds, ax
    mov  es, ax
    mov  ss, ax
    mov  sp, [exec_sp]          ; also drops the flags word INT 25h/26h leave behind
    sti
    cld
    mov  [rspbuf+2], bx
    mov  [rspbuf+4], cx
    mov  [rspbuf+6], dx
    mov  [rspbuf+8], si
    mov  [rspbuf+10], di
    mov  [rspbuf+12], bp
    pop  bp
    test byte [rxbuf+1], 0x01
    jz   .done
    call unhook24
.done:
    mov  word [rsp_len], 20
    xor  al, al
    ret

; While a DOS call runs on the host's behalf, critical errors must not stop
; at an "Abort, Retry, Ignore" prompt nobody can answer: fail the call.
hook24:
    push es
    push ax
    xor  ax, ax
    mov  es, ax
    cli
    mov  ax, [es:0x0090]
    mov  [old24], ax
    mov  ax, [es:0x0092]
    mov  [old24+2], ax
    mov  word [es:0x0090], int24
    mov  [es:0x0092], cs
    sti
    pop  ax
    pop  es
    ret

unhook24:
    push es
    push ax
    xor  ax, ax
    mov  es, ax
    cli
    mov  ax, [old24]
    mov  [es:0x0090], ax
    mov  ax, [old24+2]
    mov  [es:0x0092], ax
    sti
    pop  ax
    pop  es
    ret

int24:
    mov  al, 3                  ; fail
    iret

; KEYS: append (ascii, scancode) pairs to the BIOS keyboard buffer.
cmd_keys:
    mov  cx, [rxhdr+2]
    shr  cx, 1
    mov  si, rxbuf
    xor  dx, dx
    push es
    mov  ax, 0x0040
    mov  es, ax
    jcxz .done
.next:
    cli
    mov  bx, [es:0x001C]        ; tail
    mov  di, bx
    add  bx, 2
    cmp  bx, 0x003E
    jb   .nowrap
    mov  bx, 0x001E
.nowrap:
    cmp  bx, [es:0x001A]        ; would hit head: buffer full
    je   .full
    lodsw
    mov  [es:di], ax
    mov  [es:0x001C], bx
    sti
    inc  dx
    loop .next
    jmp  short .done
.full:
    sti
.done:
    pop  es
    mov  [rspbuf], dl
    mov  word [rsp_len], 1
    xor  al, al
    ret

; ABORT: end the interrupted program. Only meaningful from the COM1 interrupt
; (never deferred), where int_ss:int_sp is the interrupted program's stack.
cmd_abort:
    cmp  byte [mode], 0
    je   bad_cmd
    push ds
    lds  bx, [indos_ptr]
    mov  al, [bx]
    or   al, [bx-1]
    pop  ds
    jnz  .busy
    mov  al, 0x0B
    out  0x20, al               ; read the in-service register
    in   al, 0x20
    mov  ah, al
    mov  al, 0x0A
    out  0x20, al               ; back to the request register, as the BIOS expects
    or   ah, ah
    jnz  .busy                  ; we interrupted another interrupt handler
    ; Answer first: there is no coming back from the exit call.
    mov  byte [last_status], ST_OK
    mov  bx, [rxhdr]
    mov  [last_cmd], bx
    mov  byte [last_valid], 1
    xor  al, al
    xor  cx, cx
    call send_response
    cli
    mov  dx, UART_IER
    mov  al, 0x01
    out  dx, al
    mov  byte [busy], 0
    mov  ss, [int_ss]
    mov  sp, [int_sp]
    sti
    mov  ax, 0x4CFF
    int  0x21
.busy:
    mov  al, ST_BUSY
    ret

; ============================================================================
; End of resident code. The buffers below overlay the install code: by the
; time the first frame arrives the install code has finished for good.
; ============================================================================
align 2
bss:
rxhdr        equ bss
rxbuf        equ bss + 4
rspbuf       equ rxbuf + MAX_RX + 2
stack_bot    equ rspbuf + RSP_MAX
stack_top    equ stack_bot + STACK_SIZE
scratch      equ stack_top
resident_end equ scratch + SCRATCH_LEN
RES_PARAS    equ (resident_end - $$ + 0x100 + 15) / 16

init:
    cld
    mov  [res_psp], cs
    mov  ah, 0x30
    int  0x21
    mov  [dos_ver], ax
    mov  ah, 0x34
    int  0x21
    mov  [indos_ptr], bx
    mov  [indos_ptr+2], es
    push cs
    pop  es

    ; ---- command tail: /R, /U, /1../9 ----
    mov  si, 0x0081
    xor  bp, bp                 ; 0 = foreground, 1 = install, 2 = uninstall
.parse:
    lodsb
    cmp  al, 0x0D
    je   .parsed
    cmp  al, '/'
    jne  .parse
    lodsb
    cmp  al, 0x0D
    je   .parsed
    cmp  al, '1'
    jb   .parse
    cmp  al, '9'
    ja   .letter
    sub  al, '0'
    mov  [divisor], al
    jmp  .parse
.letter:
    and  al, 0xDF
    cmp  al, 'R'
    jne  .not_r
    mov  bp, 1
    jmp  .parse
.not_r:
    cmp  al, 'U'
    jne  .parse
    mov  bp, 2
    jmp  .parse

.parsed:
    call find_resident          ; CF clear: ES = segment of the resident copy
    pushf
    cmp  bp, 2
    je   .uninstall
    cmp  bp, 1
    je   .install

    ; ---- foreground ----
    popf
    jc   .fg_ok
    mov  dx, msg_active
    jmp  .fail
.fg_ok:
    call uart_init
    mov  dx, msg_fg
    mov  ah, 0x09
    int  0x21
    jmp  fg_loop

.uninstall:
    popf
    jnc  .do_remove
    mov  dx, msg_none
    jmp  .fail
.do_remove:
    call remove_resident
    jc   .chained
    mov  dx, msg_removed
    mov  ah, 0x09
    int  0x21
    mov  ax, 0x4C00
    int  0x21

.install:
    popf
    jc   .fresh
    ; A copy is already resident. If it has the same header layout and our
    ; image fits in its memory block, move in there: loading above it and
    ; freeing it would leave a hole in DOS memory on every update, and would
    ; be impossible once another program chains to it.
    cmp  byte [es:hdr_layout], HDR_LAYOUT
    jne  .replace
    mov  bx, es
    dec  bx
    mov  es, bx
    mov  ax, [es:0x0003]        ; size of its block, in paragraphs
    inc  bx
    mov  es, bx
    cmp  ax, RES_PARAS
    jae  update_in_place
.replace:
    call remove_resident
    jc   .chained
.fresh:
    mov  byte [mode], 1
    mov  es, [0x002C]
    mov  ah, 0x49
    int  0x21                   ; the environment block is not needed
    mov  ax, 0x350C
    int  0x21
    mov  [old0c], bx
    mov  [old0c+2], es
    mov  ax, 0x3528
    int  0x21
    mov  [old28], bx
    mov  [old28+2], es
    mov  ax, 0x3508
    int  0x21
    mov  [old08], bx
    mov  [old08+2], es
    push cs
    pop  es
    in   al, 0x21
    mov  [old_imr], al
    mov  dx, msg_resident
    mov  ah, 0x09
    int  0x21
    jmp  finish_install

.chained:
    mov  dx, msg_chained
.fail:
    mov  ah, 0x09
    int  0x21
    mov  ax, 0x4C01
    int  0x21

; find_resident: CF clear and ES = its segment when a resident copy owns IRQ4.
find_resident:
    mov  ax, 0x350C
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

; update_in_place: ES = resident segment, whose block is big enough for this
; version. Copies the resident part of this image over the old one and exits
; normally; the code lives on in the old block. The interrupt vectors are not
; touched: they (or whoever chains to us) already point at the entry jumps,
; whose addresses do not change.
update_in_place:
    cli
    mov  dx, UART_IER
    xor  al, al
    out  dx, al
    mov  si, old0c              ; inherit the vectors the old copy chained to
    mov  cx, 6
.inherit:
    mov  ax, [es:si]
    mov  [si], ax
    add  si, 2
    loop .inherit
    mov  al, [es:old_imr]
    mov  [old_imr], al
    mov  [res_psp], es
    mov  byte [mode], 1
    mov  si, 0x0100
    mov  di, 0x0100
    mov  cx, bss - $$
    rep  movsb
    push ds
    push es
    pop  ds
    call uart_init
    mov  dx, UART_IER
    mov  al, 0x01
    out  dx, al
    in   al, 0x21
    and  al, 0xEF
    out  0x21, al
    pop  ds
    sti
    push cs
    pop  es
    mov  dx, msg_updated
    mov  ah, 0x09
    int  0x21
    mov  ax, 0x4C00
    int  0x21

; check_vectors: ES = resident segment (preserved). CF set if another program
; has hooked IRQ4, the DOS idle interrupt or the timer since it was installed.
check_vectors:
    mov  [tmp_seg], es
    mov  ax, 0x350C
    int  0x21
    mov  ax, es
    cmp  ax, [tmp_seg]
    jne  .no
    mov  ax, 0x3528
    int  0x21
    mov  ax, es
    cmp  ax, [tmp_seg]
    jne  .no
    mov  ax, 0x3508
    int  0x21
    mov  ax, es
    cmp  ax, [tmp_seg]
    jne  .no
    clc
    ret
.no:
    mov  es, [tmp_seg]
    stc
    ret

; remove_resident: ES = resident segment. Unhooks it and frees its memory.
; CF set if another program has hooked the same vectors since (removing it
; would cut that program out of the chain).
remove_resident:
    call check_vectors
    jc   .no
    cli
    mov  dx, UART_IER
    xor  al, al
    out  dx, al
    test byte [es:old_imr], 0x10
    jz   .unmasked
    in   al, 0x21
    or   al, 0x10
    out  0x21, al
.unmasked:
    sti
    push ds
    lds  dx, [es:old0c]
    mov  ax, 0x250C
    int  0x21
    lds  dx, [es:old28]
    mov  ax, 0x2528
    int  0x21
    lds  dx, [es:old08]
    mov  ax, 0x2508
    int  0x21
    pop  ds
    mov  es, [es:res_psp]
    mov  ah, 0x49
    int  0x21                   ; release its memory
    push cs
    pop  es
    clc
    ret
.no:
    push cs
    pop  es
    stc
    ret

tmp_seg:      dw 0
msg_fg:       db 13, 10, "MON25 1.0 foreground on COM1. Esc to quit.", 13, 10, "$"
msg_resident: db "MON25 1.0 resident on COM1.", 13, 10, "$"
msg_updated:  db "MON25 1.0 resident on COM1 (replaced the running copy).", 13, 10, "$"
msg_removed:  db "MON25 removed.", 13, 10, "$"
msg_none:     db "MON25 is not resident.", 13, 10, "$"
msg_active:   db "MON25 is resident; use MON25 /U first.", 13, 10, "$"
msg_chained:  db "MON25: another program hooked its vectors; not removed.", 13, 10, "$"
