; ============================================================================
; boot.asm - Minimal 8086 Boot Sector Harness to Load & Run hello.com at 0x0100
; Loads Sector 2 (LBA 1) into 1000:0100 and far-calls it like DOS/Serial Loader
; ============================================================================

BITS 16
CPU 8086
ORG 0x7C00

PAYLOAD_SEG equ 0x1000
PAYLOAD_OFF equ 0x0100

boot_start:
    cli
    xor  ax, ax
    mov  ds, ax
    mov  es, ax
    mov  ss, ax
    mov  sp, 0x7C00             ; Stack grows down below 0x7C00
    sti
    cld

    mov  [boot_drive], dl       ; Save BIOS boot drive number

    ; Set 80x25 16-color text mode (Mode 03h) & clear screen with IBM Blue (1Fh)
    mov  ax, 0x0003
    int  0x10

    mov  ax, 0x0600             ; AH=06h (scroll up/clear), AL=0 (full screen)
    mov  bh, 0x1F               ; Attribute: White text on Blue background
    xor  cx, cx                 ; Upper-left (0,0)
    mov  dx, 0x184F             ; Lower-right (24,79)
    int  0x10

    ; Move cursor to (0,0)
    mov  ah, 0x02
    xor  bh, bh
    xor  dx, dx
    int  0x10

    mov  si, msg_boot
    call print_str

    ; Load Sector 2 (Cylinder 0, Head 0, Sector 2) into PAYLOAD_SEG:PAYLOAD_OFF
    mov  ax, PAYLOAD_SEG
    mov  es, ax
    mov  bx, PAYLOAD_OFF        ; ES:BX = 1000:0100

    mov  ah, 0x02               ; BIOS INT 13h Read Sectors
    mov  al, 0x01               ; Read 1 sector (512 bytes)
    mov  ch, 0x00               ; Cylinder 0
    mov  cl, 0x02               ; Sector 2 (1-indexed)
    mov  dh, 0x00               ; Head 0
    mov  dl, [boot_drive]       ; Drive number
    int  0x13
    jc   disk_error

    ; Prepare segment registers to mimic a .COM environment at 1000:0100
    ; Put a 'RETF' (0xCB) at 1000:0000 and push 0x0000 on stack so 'RET' in
    ; hello.com returns cleanly back to our boot harness via 1000:0000 -> RETF!
    mov  byte [es:0x0000], 0xCB ; 0xCB = RETF at PSP:0000

    push cs                     ; Return CS for RETF
    mov  ax, .after_payload
    push ax                     ; Return IP for RETF

    xor  ax, ax
    push ax                     ; Near RET inside hello.com pops IP=0x0000 (which executes RETF)

    mov  ax, PAYLOAD_SEG
    mov  ds, ax
    mov  es, ax
    jmp  PAYLOAD_SEG:PAYLOAD_OFF

.after_payload:
    xor  ax, ax
    mov  ds, ax
    mov  es, ax
    mov  si, msg_done
    call print_str

    ; Write verification sector (Sector 3) so host test can confirm execution
    mov  bx, msg_done
    mov  ah, 0x03               ; BIOS INT 13h Write Sectors
    mov  al, 0x01               ; Write 1 sector
    mov  ch, 0x00               ; Cylinder 0
    mov  cl, 0x03               ; Sector 3
    mov  dh, 0x00               ; Head 0
    mov  dl, [boot_drive]
    int  0x13

.halt:
    hlt
    jmp  .halt

disk_error:
    mov  si, msg_err
    call print_str
    jmp  boot_start.halt

print_str:
    lodsb
    test al, al
    jz   .out
    mov  ah, 0x0E
    mov  bh, 0x00
    int  0x10
    jmp  print_str
.out:
    ret

boot_drive: db 0
msg_boot:   db "[BOOT] IBM PS/2 8086 Harness: Loading hello.com -> 1000:0100...", 13, 10, 0
msg_done:   db 13, 10, "[DONE] Payload returned cleanly (0x0100 -> 0x0000). System halted.", 13, 10, 0
msg_err:    db "[ERR]  Floppy read failed!", 13, 10, 0

times 510 - ($ - $$) db 0
dw 0xAA55
