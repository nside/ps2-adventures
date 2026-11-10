; disk_read_scan: read up to 8 sectors through the BIOS and report which of
; them are a single repeated byte, so the host need not fetch those.
; Far-called with DS = ES = monitor segment, SI = load offset of this routine.
;   in : AX = 0x0200 + sector count (1..8), CX = cylinder/sector and DX =
;        head/drive exactly as INT 13h takes them, DI = buffer offset
;   out: CF clear, BX = bitmap (bit n set: sector n is uniform), and the
;        repeated byte of each uniform sector at offset 2 of this routine;
;        or CF set, AH = BIOS status after three attempts
BITS 16
CPU 8086
ORG 0
    jmp  short start
fills:  times 8 db 0            ; offset 2: the host reads this table
start:
    cld
    mov  [si+v_ax], ax
    mov  [si+v_cx], cx
    mov  [si+v_dx], dx
    mov  byte [si+v_tries], 3
.try:
    mov  ax, [si+v_ax]
    mov  cx, [si+v_cx]
    mov  dx, [si+v_dx]
    mov  bx, di
    push si
    push di
    int  0x13
    pop  di
    pop  si
    jnc  .scan
    mov  [si+v_err], ah
    xor  ax, ax
    mov  dx, [si+v_dx]
    push si
    push di
    int  0x13                   ; reset the controller before retrying
    pop  di
    pop  si
    dec  byte [si+v_tries]
    jnz  .try
    mov  ah, [si+v_err]
    xor  al, al
    stc
    retf
.scan:
    mov  cl, [si+v_ax]
    xor  ch, ch
    xor  bx, bx
    mov  dx, 1
    mov  word [si+v_i], 0
.sector:
    mov  al, [di]
    push cx
    push di
    mov  cx, 512
    repe scasb
    pop  di
    pop  cx
    jne  .mixed
    or   bx, dx
    push bx
    mov  bx, [si+v_i]
    mov  [si+bx+fills], al
    pop  bx
.mixed:
    shl  dx, 1
    inc  word [si+v_i]
    add  di, 512
    loop .sector
    xor  ax, ax
    clc
    retf
v_ax:    dw 0
v_cx:    dw 0
v_dx:    dw 0
v_i:     dw 0
v_tries: db 0
v_err:   db 0
