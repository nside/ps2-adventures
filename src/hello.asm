; ============================================================================
; hello.asm - 16-bit 8086 Real-Mode "Hello World" (.COM payload)
; Target: IBM PS/2 Model 25 (8525-004) - Intel 8086 @ 8 MHz, MCGA, COM1
; Assemble: nasm -f bin src/hello.asm -o build/hello.com
; ============================================================================

BITS 16
CPU 8086
ORG 0x0100

COM1_BASE   equ 0x03F8          ; COM1 I/O base port

start:
    cld                         ; Clear direction flag for string ops
    push cs
    pop  ds                     ; Ensure DS == CS for flat .COM execution

    ; 1. Initialize COM1 UART (8250/16450) to 115,200 baud, 8N1
    call serial_init_115200

    ; 2. Print greeting to both MCGA display (BIOS INT 10h) and COM1 serial
    mov  si, msg_hello
    call print_both

    ; 3. Return to caller (DOS PSP INT 20h at 0x0000 or serial bootstrapper)
    ret

; ----------------------------------------------------------------------------
; serial_init_115200: Configure COM1 (0x3F8) for 115200 baud, 8N1
; ----------------------------------------------------------------------------
serial_init_115200:
    mov  dx, COM1_BASE + 1      ; Interrupt Enable Register (IER)
    xor  al, al
    out  dx, al                 ; Disable UART interrupts

    mov  dx, COM1_BASE + 3      ; Line Control Register (LCR)
    mov  al, 0x80               ; Enable DLAB (Divisor Latch Access Bit)
    out  dx, al

    mov  dx, COM1_BASE + 0      ; Divisor Latch Low (DLL)
    mov  al, 0x01               ; 115200 / 1 = 115200 baud
    out  dx, al

    mov  dx, COM1_BASE + 1      ; Divisor Latch High (DLH)
    xor  al, al
    out  dx, al

    mov  dx, COM1_BASE + 3      ; Line Control Register (LCR)
    mov  al, 0x03               ; Clear DLAB, 8 data bits, no parity, 1 stop bit (8N1)
    out  dx, al

    mov  dx, COM1_BASE + 4      ; Modem Control Register (MCR)
    mov  al, 0x03               ; Assert DTR and RTS
    out  dx, al
    ret

; ----------------------------------------------------------------------------
; print_both: Null-terminated string in DS:SI -> BIOS INT 10h + COM1
; ----------------------------------------------------------------------------
print_both:
.loop:
    lodsb                       ; AL = [DS:SI++]
    test al, al
    jz   .done

    ; Output character to MCGA screen via BIOS Video Teletype (INT 10h, AH=0Eh)
    push ax
    mov  ah, 0x0E
    mov  bh, 0x00               ; Page 0
    mov  bl, 0x0F               ; Bright white foreground (in graphics modes)
    int  0x10
    pop  ax

    ; Output character to COM1 serial port
    call serial_putc
    jmp  .loop
.done:
    ret

; ----------------------------------------------------------------------------
; serial_putc: Transmit byte in AL over COM1 when THR is empty
; ----------------------------------------------------------------------------
serial_putc:
    push ax
    mov   cx, 0x8000            ; Timeout guard so emulator/hardware never hangs
    mov  dx, COM1_BASE + 5      ; Line Status Register (LSR)
.wait_thre:
    in   al, dx
    test al, 0x20               ; Bit 5: Transmitter Holding Register Empty (THRE)
    jnz  .ready
    loop .wait_thre
.ready:
    pop  ax
    mov  dx, COM1_BASE + 0      ; Transmit Holding Register (THR)
    out  dx, al
    ret

; ----------------------------------------------------------------------------
; Data
; ----------------------------------------------------------------------------
msg_hello:
    db 13, 10
    db "======================================================", 13, 10
    db " Hello, World from IBM PS/2 Model 25 (8525-004)!", 13, 10
    db " CPU : Intel 8086 @ 8 MHz (16-bit Real Mode)", 13, 10
    db " VID : MCGA BIOS INT 10h | I/O : COM1 @ 115,200 8N1", 13, 10
    db "======================================================", 13, 10, 0
