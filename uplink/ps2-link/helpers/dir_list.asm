; dir_list: directory search. Saves and restores the caller's disk transfer
; area so the interrupted program never notices.
; Far-called with DS = ES = monitor segment, SI = load offset of this routine.
;   in : DX = offset of ASCIIZ pattern, DI = output buffer offset,
;        CX = maximum entries to return, BX = entries to skip first
;   out: CF clear, AX = entries stored (22 bytes each: attr, time, date, size,
;        name[13]), BX = 1 if more entries remain;
;        or CF set, AX = DOS error code (bad path, drive not ready, ...)
BITS 16
CPU 8086
ORG 0
    mov  [si+v_max], cx
    mov  [si+v_skip], bx
    mov  word [si+v_n], 0
    mov  word [si+v_err], 0
    push es
    mov  ah, 0x2F
    int  0x21
    mov  [si+v_dta], bx
    mov  [si+v_dta+2], es
    pop  es
    push dx
    lea  dx, [si+dta]
    mov  ah, 0x1A
    int  0x21
    pop  dx
    mov  cx, 0x0037
    mov  ah, 0x4E
    int  0x21
    jnc  .entry
    cmp  ax, 18                 ; no more files: an empty result, not an error
    je   .none
    cmp  ax, 2
    je   .none
    mov  [si+v_err], ax
    jmp  short .none
.entry:
    cmp  word [si+v_skip], 0
    je   .take
    dec  word [si+v_skip]
    jmp  short .next
.take:
    mov  ax, [si+v_n]
    cmp  ax, [si+v_max]
    jae  .more
    push si
    lea  si, [si+dta+0x15]
    mov  cx, 22
    rep  movsb
    pop  si
    inc  word [si+v_n]
.next:
    mov  ah, 0x4F
    int  0x21
    jnc  .entry
.none:
    xor  bx, bx
    jmp  short .restore
.more:
    mov  bx, 1
.restore:
    push bx
    push ds
    lds  dx, [si+v_dta]
    mov  ah, 0x1A
    int  0x21
    pop  ds
    pop  bx
    mov  ax, [si+v_err]
    or   ax, ax
    jnz  .fail
    mov  ax, [si+v_n]
    clc
    retf
.fail:
    stc
    retf
v_max:  dw 0
v_skip: dw 0
v_n:    dw 0
v_err:  dw 0
v_dta:  dd 0
dta:    times 43 db 0
