; file_write: write one chunk of a file.
; Far-called with DS = ES = monitor segment, SI = load offset of this routine.
;   in : DX = offset of ASCIIZ path, DI = buffer offset, CX = byte count,
;        BX = file position low word, BP = position high word,
;        AX = 0 create or truncate first, 1 open the existing file
;   out: CF clear, AX = bytes written (short count means disk full);
;        or CF set, AX = DOS error code
BITS 16
CPU 8086
ORG 0
    mov  [si+v_cnt], cx
    mov  [si+v_poslo], bx
    mov  [si+v_poshi], bp
    or   ax, ax
    jnz  .open
    mov  ah, 0x3C
    xor  cx, cx
    int  0x21
    jmp  short .opened
.open:
    mov  ax, 0x3D02
    int  0x21
.opened:
    jc   .err
    mov  bx, ax
    mov  ax, 0x4200
    mov  cx, [si+v_poshi]
    mov  dx, [si+v_poslo]
    int  0x21
    jc   .err_close
    mov  ah, 0x40
    mov  cx, [si+v_cnt]
    mov  dx, di
    int  0x21
    jc   .err_close
    push ax
    mov  ah, 0x3E
    int  0x21
    pop  ax
    clc
    retf
.err_close:
    push ax
    mov  ah, 0x3E
    int  0x21
    pop  ax
.err:
    stc
    retf
v_cnt:   dw 0
v_poslo: dw 0
v_poshi: dw 0
