; Safe first-stage verification payload for the hand-entered LPT loader.
; It only prints a message through the BIOS and returns to DEBUG via INT 3.
BITS 16
CPU 8086
ORG 0x0140

start:
    push cs
    pop  ds
    mov  si, message
.print:
    lodsb
    test al, al
    jz   .done
    mov  ah, 0x0E
    xor  bx, bx
    int  0x10
    jmp  .print
.done:
    int  3

message:
    db 13, 10, "LINK OK - PAYLOAD RECEIVED", 13, 10, 0
