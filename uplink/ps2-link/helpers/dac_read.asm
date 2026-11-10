; dac_read: read video DAC palette entries (3 bytes each, 6 bits per channel).
; Far-called with ES = monitor segment.
;   in : DI = buffer offset, CX = number of entries, BX = first entry
BITS 16
CPU 8086
ORG 0
    cld
    mov  dx, 0x03C7
    mov  al, bl
    out  dx, al
    mov  dx, 0x03C9
    mov  ax, cx
    add  cx, cx
    add  cx, ax
.next:
    in   al, dx
    stosb
    loop .next
    retf
