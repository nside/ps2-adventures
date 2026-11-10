; file_crc: length and CRC-16/XMODEM of a whole file, computed on the PS/2 so
; a transfer can be verified without sending the data back.
; Far-called with DS = ES = monitor segment, SI = load offset of this routine.
;   in : DX = offset of ASCIIZ path, DI = buffer offset, CX = buffer size
;   out: CF clear, AX = crc, BX = length low word, DX = length high word;
;        or CF set, AX = DOS error code
BITS 16
CPU 8086
ORG 0
    mov  [si+v_buf], di
    mov  [si+v_cap], cx
    xor  ax, ax
    mov  [si+v_crc], ax
    mov  [si+v_lenlo], ax
    mov  [si+v_lenhi], ax
    mov  ax, 0x3D00
    int  0x21
    jc   .err
    mov  [si+v_handle], ax
.chunk:
    mov  bx, [si+v_handle]
    mov  cx, [si+v_cap]
    mov  dx, [si+v_buf]
    mov  ah, 0x3F
    int  0x21
    jc   .err_close
    or   ax, ax
    jz   .eof
    add  [si+v_lenlo], ax
    adc  word [si+v_lenhi], 0
    mov  cx, ax
    mov  di, [si+v_buf]
    mov  bx, [si+v_crc]
.byte:
    xor  bh, [di]
    inc  di
    mov  dx, 8
.bit:
    shl  bx, 1
    jnc  .skip
    xor  bx, 0x1021
.skip:
    dec  dx
    jnz  .bit
    loop .byte
    mov  [si+v_crc], bx
    jmp  .chunk
.eof:
    mov  bx, [si+v_handle]
    mov  ah, 0x3E
    int  0x21
    mov  ax, [si+v_crc]
    mov  bx, [si+v_lenlo]
    mov  dx, [si+v_lenhi]
    clc
    retf
.err_close:
    push ax
    mov  bx, [si+v_handle]
    mov  ah, 0x3E
    int  0x21
    pop  ax
.err:
    stc
    retf
v_buf:    dw 0
v_cap:    dw 0
v_crc:    dw 0
v_lenlo:  dw 0
v_lenhi:  dw 0
v_handle: dw 0
