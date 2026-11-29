; ============================================================================
; imgboot.asm - IMGBOOT v2.0: DOS HDD-Backed Floppy Chainloader & Boot Menu
; Target: Intel 8086 real mode, PC-DOS 3.30+ .COM (ORG 0x0100)
; Machine: IBM PS/2 Model 25 (8525-004) & any IBM PC/XT/AT/PS/2 compatible
; ============================================================================
; Usage:
;   IMGBOOT <IMAGE_PATH> [/RO] [/LOCK] [/DRY]
;   IMGBOOT /MENU[=<CFGFILE>] [/RO] [/LOCK] [/DRY]
;
; Options:
;   <IMAGE_PATH>     Raw floppy image on C: (e.g. C:\ELKS\ELKS.IMG, \ELKS.IMG,
;                    or relative ELKS.IMG resolved via DOS INT 21h AH=47h)
;   /MENU[=<FILE>]   Interactive multi-OS boot menu reading IMGBOOT.CFG (or
;                    <FILE>); also auto-launched when invoked with no image
;                    path and IMGBOOT.CFG exists in the current directory
;   /RO              Make virtual floppy A: (DL=00h) read-only (AH=03h, CF=1)
;   /LOCK            Write-protect physical HDD C: (DL=80h) against direct writes
;                    (AH=03h/05h/0Bh -> AH=03h, CF=1) while allowing mapped A: I/O
;   /DRY             Dry-run: resolve FAT12/FAT16 extents, verify geometry and
;                    boot signature 0xAA55, print full diagnostics, exit code 0
;   /?               Print usage help and exit code 1
;
; Architecture:
;   1. Recovers immutable pre-DOS ROM BIOS INT 13h via DOS 3.30+ INT 2Fh AH=13h
;      (restoring DOS's internal vectors untouched), with IVT >= C000h and
;      F000:EC59 fallbacks.
;   2. Reads MBR + FAT12/FAT16 VBR/BPB on DL=80h via ROM INT 13h, traverses
;      directories, walks the cluster chain (with 512 B FAT sector cache), and
;      coalesces contiguous clusters into up to 256 compact 6-byte extents.
;   3. Reserves 4 KB at top of conventional RAM ([0040:0013] -= 4), installs
;      an EBDA-style resident INT 13h shim + extent table + DMA-safe 512 B
;      bounce buffer at res_seg:0000..0FFF, disarms COM1/IRQ4 and cleans up
;      low-RAM TSR vectors, then chainloads virtual sector 0 to 0000:7C00!
; ============================================================================

BITS 16
CPU 8086
ORG 0x0100

; Layout inside 4 KB resident segment (res_seg:0000..0FFF)
RES_EXTENTS_OFF  equ 0x0600     ; 256 * 6 = 1,536 bytes (0x0600..0x0BFF)
RES_BOUNCE_OFF   equ 0x0C00     ; 512-byte DMA-safe bounce buffer (0x0C00..0x0DFF)
RES_STACK_TOP    equ 0x1000     ; 512-byte private stack (0x0E00..0x0FFF) for INT 13h R/W
MAX_EXTENTS      equ 256
SEC_SIZE         equ 512

; Interactive boot menu limits & entry layout (128 bytes per entry in BSS)
MAX_MENU_ENTRIES equ 8
MENU_ENT_SIZE    equ 128
ENT_LABEL        equ 0          ; 40 bytes (39 chars + NUL)
ENT_PATH         equ 40         ; 80 bytes (79 chars + NUL)
ENT_FLAGS        equ 120        ; bit0=/RO, bit1=/LOCK, bit2=/DRY
ENT_IS_EXIT      equ 121        ; 1 if special EXIT entry
CFG_MAX_BYTES    equ 2048

FLAG_BIT_RO      equ 0x01
FLAG_BIT_LOCK    equ 0x02
FLAG_BIT_DRY     equ 0x04

; IBM PS/2 Model 25 confirmed ROM BIOS entry points
ROM_SEG         equ 0xF000
ROM_INT08_OFF   equ 0xFEA5
ROM_INT09_OFF   equ 0xE987
ROM_INT10_OFF   equ 0xF065
ROM_INT13_OFF   equ 0xEC59
ROM_INT16_OFF   equ 0xE82E

; ============================================================================
; Transient DOS .COM loader (starts at CS:0100h)
; ============================================================================

entry:
    jmp  near main

; ---- Transient initialized state ----
flag_ro:        db 0
flag_lock:      db 0
flag_dry:       db 0
flag_menu:      db 0
has_path:       db 0

cfg_path_ptr:   dw str_default_cfg
cfg_default:    dw 1
cfg_timeout:    dw 0
menu_count:     db 0
menu_sel:       db 0
timeout_active: db 0
rem_secs:       dw 0
last_tick:      dw 0
tick_accum:     dw 0
cfg_next_line:  dw 0
cfg_field2:     dw 0
cfg_field3:     dw 0

rom_int13_off:  dw 0
rom_int13_seg:  dw 0
hdd_spt:        dw 0
hdd_heads:      dw 0

part_lba_lo:    dw 0
part_lba_hi:    dw 0
bpb_spc:        dw 0
bpb_rsvd:       dw 0
bpb_nfats:      dw 0
bpb_root_ent:   dw 0
bpb_spf:        dw 0
fat_lba_lo:     dw 0
fat_lba_hi:     dw 0
root_lba_lo:    dw 0
root_lba_hi:    dw 0
root_secs:      dw 0
data_lba_lo:    dw 0
data_lba_hi:    dw 0
is_fat16:       db 0
fat_cache_sec:  dw 0xFFFF

file_size_lo:   dw 0
file_size_hi:   dw 0
file_secs_lo:   dw 0
file_secs_hi:   dw 0
first_cluster:  dw 0
ext_count:      dw 0

v_cyls:         dw 0
v_heads:        dw 0
v_spt:          dw 0
v_type:         db 0

new_base_kb:    dw 0
res_seg_val:    dw 0

; Working variables for directory/FAT walk
cur_dir_clus:   dw 0
comp_is_last:   db 0
comp_next_ptr:  dw 0
tmp_lba_lo:     dw 0
tmp_lba_hi:     dw 0
rem_secs_lo:    dw 0
rem_secs_hi:    dw 0
fat_orig_clus:  dw 0
fat_lo_byte:    db 0
fat_cur_sec:    dw 0
psec_tmp:       db 0

; ============================================================================
; Main Entry Point
; ============================================================================
main:
    cld
    push cs
    pop  ds
    push cs
    pop  es

    ; Parse command line from PSP 0x0080..0x00FF
    call parse_cmdline
    jc   .show_usage

    ; Disallow combining an explicit image path with /MENU
    cmp  byte [flag_menu], 0
    je   .chk_has_path
    cmp  byte [has_path], 0
    jne  .show_usage
    call run_menu_mode
    jc   .fail_exit
    jmp  short .have_image

.chk_has_path:
    cmp  byte [has_path], 0
    jne  .have_image
    ; No image path and no explicit /MENU: auto-launch menu if IMGBOOT.CFG exists
    call probe_default_cfg
    jc   .show_usage            ; no IMGBOOT.CFG -> print usage & exit 1
    call run_menu_with_handle
    jc   .fail_exit

.have_image:
    ; Print banner
    mov  dx, msg_banner
    call print_str

    ; 1. Verify file exists via DOS INT 21h and obtain 32-bit byte size
    call stat_image_file
    jc   .fail_exit

    ; 2. Canonicalize path relative to C:\ root
    call canonicalize_path
    jc   .fail_exit

    ; 3. Recover pre-DOS ROM BIOS INT 13h vector
    call recover_rom_int13

    ; 4. Query physical HDD (DL=80h) geometry via ROM INT 13h AH=08h
    call query_hdd_geometry
    jc   .fail_exit

    ; 5. Read MBR (LBA 0) -> locate active/first FAT12/FAT16 partition
    call parse_mbr
    jc   .fail_exit

    ; 6. Read partition VBR -> parse BPB & compute FAT/root/data LBAs
    call parse_vbr
    jc   .fail_exit

    ; 7. Walk directory tree on C: to find image's first cluster
    call locate_file_cluster
    jc   .fail_exit

    ; 8. Walk FAT12/FAT16 cluster chain & coalesce contiguous extents
    call build_extent_table
    jc   .fail_exit

    ; 9. Read virtual sector 0, verify 0xAA55 signature, determine floppy CHS
    call verify_and_detect_geom
    jc   .fail_exit

    ; 10. Compute reserved EBDA segment ([0040:0013] - 4) << 6
    push es
    mov  ax, 0x0040
    mov  es, ax
    mov  ax, [es:0x0013]
    pop  es
    cmp  ax, 64
    jb   .err_mem
    sub  ax, 4
    mov  [new_base_kb], ax
    mov  cl, 6
    shl  ax, cl
    mov  [res_seg_val], ax

    ; 11. Print full diagnostics
    call print_diagnostics

    ; 12. If /DRY mode, exit cleanly to DOS with code 0
    cmp  byte [flag_dry], 0
    je   .do_boot
    mov  dx, msg_dry_ok
    call print_str
    mov  ax, 0x4C00
    int  0x21

.do_boot:
    mov  dx, msg_booting
    call print_str
    jmp  near teardown_and_boot

.err_mem:
    mov  dx, msg_err_mem
    call print_str
.fail_exit:
    mov  ax, 0x4C01
    int  0x21

.show_usage:
    mov  dx, msg_usage
    call print_str
    mov  ax, 0x4C01
    int  0x21

; ============================================================================
; Command-line parser: IMGBOOT <IMAGE_PATH> [/RO] [/LOCK] [/DRY] [/?]
; Returns CF=0 on valid parse, CF=1 on /? or invalid switch
; ============================================================================
parse_cmdline:
    xor  cx, cx
    mov  cl, [0x0080]           ; PSP command tail length
    test cx, cx
    jz   .done_ok               ; empty -> has_path stays 0 -> usage

    mov  si, 0x0081
    mov  bx, si
    add  bx, cx                 ; BX = end pointer (exclusive)

.next_tok:
    cmp  si, bx
    jae  .done_ok
    mov  al, [si]
    cmp  al, 0x0D
    je   .done_ok
    cmp  al, ' '
    je   .skip_ws
    cmp  al, 0x09               ; tab
    je   .skip_ws
    jmp  short .got_tok
.skip_ws:
    inc  si
    jmp  short .next_tok

.got_tok:
    cmp  al, '/'
    je   .parse_switch

    ; Non-switch token -> IMAGE_PATH (only accept one path)
    cmp  byte [has_path], 0
    jne  .bad_arg
    mov  di, raw_path
    xor  dx, dx                 ; length counter
.copy_path:
    cmp  si, bx
    jae  .end_path
    mov  al, [si]
    cmp  al, 0x0D
    je   .end_path
    cmp  al, ' '
    je   .end_path
    cmp  al, 0x09
    je   .end_path
    cmp  dx, 126
    jae  .bad_arg
    stosb
    inc  si
    inc  dx
    jmp  short .copy_path
.end_path:
    xor  al, al
    stosb
    mov  byte [has_path], 1
    jmp  short .next_tok

.parse_switch:
    inc  si                     ; skip '/'
    ; Copy uppercase switch name into sw_buf (up to 15 chars)
    mov  di, sw_buf
    xor  dx, dx
.copy_sw:
    cmp  si, bx
    jae  .end_sw
    mov  al, [si]
    cmp  al, 0x0D
    je   .end_sw
    cmp  al, ' '
    je   .end_sw
    cmp  al, 0x09
    je   .end_sw
    cmp  al, '/'                ; adjacent switch like /RO/LOCK
    je   .end_sw
    cmp  al, '='                ; switch value like /MENU=FILE.CFG
    je   .end_sw
    cmp  dx, 15
    jae  .bad_arg
    call upcase_al
    stosb
    inc  si
    inc  dx
    jmp  short .copy_sw
.end_sw:
    xor  al, al
    stosb

    ; Check if '=' immediately follows switch name (only valid for /MENU=<file>)
    xor  ah, ah                 ; AH=1 if '=' follows switch name
    cmp  si, bx
    jae  .sw_match
    cmp  byte [si], '='
    jne  .sw_match
    mov  ah, 1
    inc  si                     ; skip '='
.sw_match:
    ; Check /MENU first (may carry =<cfgfile>)
    push ax
    push si
    mov  si, sw_buf
    mov  di, str_sw_menu
    call streq
    jc   .chk_other_sw
    pop  si
    pop  ax
    mov  byte [flag_menu], 1
    test ah, ah
    jz   .menu_sw_done
    mov  di, cfg_path_buf
    xor  dx, dx
.copy_cfg:
    cmp  si, bx
    jae  .end_cfg
    mov  al, [si]
    cmp  al, 0x0D
    je   .end_cfg
    cmp  al, ' '
    je   .end_cfg
    cmp  al, 0x09
    je   .end_cfg
    cmp  dx, 126
    jae  .bad_arg
    stosb
    inc  si
    inc  dx
    jmp  short .copy_cfg
.end_cfg:
    test dx, dx
    jz   .bad_arg               ; empty /MENU= is invalid
    xor  al, al
    stosb
    mov  word [cfg_path_ptr], cfg_path_buf
.menu_sw_done:
    jmp  near .next_tok

.chk_other_sw:
    pop  si
    pop  ax
    test ah, ah
    jnz  .bad_arg               ; '=' is only valid on /MENU=<file>

    ; Match known switches: ?, RO, LOCK, DRY
    push si
    mov  si, sw_buf
    mov  di, str_sw_help
    call streq
    jc   .chk_ro
    pop  si
    jmp  short .bad_arg
.chk_ro:
    mov  si, sw_buf
    mov  di, str_sw_ro
    call streq
    jc   .chk_lock
    mov  byte [flag_ro], 1
    pop  si
    jmp  near .next_tok
.chk_lock:
    mov  si, sw_buf
    mov  di, str_sw_lock
    call streq
    jc   .chk_dry
    mov  byte [flag_lock], 1
    pop  si
    jmp  near .next_tok
.chk_dry:
    mov  si, sw_buf
    mov  di, str_sw_dry
    call streq
    jc   .sw_unknown
    mov  byte [flag_dry], 1
    pop  si
    jmp  near .next_tok
.sw_unknown:
    pop  si
.bad_arg:
    stc
    ret

.done_ok:
    clc
    ret

; Compare NUL-terminated DS:SI and ES:DI; CF=0 if equal, CF=1 if different
streq:
.lp:
    mov  al, [si]
    cmp  al, [di]
    jne  .ne
    test al, al
    jz   .eq
    inc  si
    inc  di
    jmp  short .lp
.eq:
    clc
    ret
.ne:
    stc
    ret

upcase_al:
    cmp  al, 'a'
    jb   .ret
    cmp  al, 'z'
    ja   .ret
    sub  al, 0x20
.ret:
    ret

; ============================================================================
; Open image via DOS INT 21h AH=3Dh, seek EOF (AH=42h) for size, close (AH=3Eh)
; ============================================================================
stat_image_file:
    mov  dx, raw_path
    mov  ax, 0x3D00             ; open read-only
    int  0x21
    jc   .err_open
    mov  bx, ax                 ; BX = handle

    mov  ax, 0x4202             ; LSEEK from EOF
    xor  cx, cx
    xor  dx, dx
    int  0x21
    pushf
    push dx
    push ax
    mov  ah, 0x3E               ; close handle unconditionally
    int  0x21
    pop  ax
    pop  dx
    popf
    jc   .err_open

    mov  [file_size_lo], ax
    mov  [file_size_hi], dx

    ; Must be non-zero and a multiple of 512 bytes
    mov  cx, ax
    or   cx, dx
    jz   .err_size
    test ax, 0x01FF
    jnz  .err_size

    ; file_secs = file_size >> 9 (pure 8086)
    mov  al, ah
    mov  ah, dl
    mov  dl, dh
    xor  dh, dh
    shr  dx, 1
    rcr  ax, 1
    mov  [file_secs_lo], ax
    mov  [file_secs_hi], dx
    clc
    ret

.err_open:
    mov  dx, msg_err_open
    call print_str
    stc
    ret

.err_size:
    mov  dx, msg_err_size
    call print_str
    stc
    ret

; ============================================================================
; Canonicalize raw_path -> canon_path (uppercase, relative to C:\ root, no lead \)
; ============================================================================
canonicalize_path:
    mov  si, raw_path
    xor  dl, dl                 ; DL=0 -> default drive for INT 21h AH=47h

    ; Check for drive letter "X:"
    cmp  byte [si], 0
    je   .err_path
    cmp  byte [si+1], ':'
    jne  .no_drive
    mov  al, [si]
    call upcase_al
    cmp  al, 'C'
    jne  .err_drive
    add  si, 2                  ; skip "C:"
    mov  dl, 3                  ; drive 3 = C: for INT 21h AH=47h

.no_drive:
    mov  di, canon_path
    mov  al, [si]
    cmp  al, '\'
    je   .skip_lead
    cmp  al, '/'
    je   .skip_lead

    ; Relative path: prepend DOS current directory via INT 21h AH=47h
    push si
    mov  si, cwd_buf
    mov  byte [si], 0
    mov  ah, 0x47
    int  0x21
    pop  si
    jc   .err_cwd

    ; Copy cwd_buf into canon_path (normalizing / -> \ and uppercasing)
    push si
    mov  si, cwd_buf
    ; Skip any leading slash if returned
.cwd_lead:
    mov  al, [si]
    cmp  al, '\'
    je   .cwd_lead_next
    cmp  al, '/'
    jne  .cwd_copy
.cwd_lead_next:
    inc  si
    jmp  short .cwd_lead
.cwd_copy:
    lodsb
    test al, al
    jz   .cwd_done
    cmp  al, '/'
    jne  .cwd_not_sl
    mov  al, '\'
.cwd_not_sl:
    call upcase_al
    stosb
    jmp  short .cwd_copy
.cwd_done:
    pop  si
    ; Append '\' separator if CWD was non-empty and doesn't already end with '\'
    cmp  di, canon_path
    je   .copy_rest
    cmp  byte [di-1], '\'
    je   .copy_rest
    mov  al, '\'
    stosb
    jmp  short .copy_rest

.skip_lead:
    inc  si
    mov  al, [si]
    cmp  al, '\'
    je   .skip_lead
    cmp  al, '/'
    je   .skip_lead

.copy_rest:
    lodsb
    test al, al
    jz   .finish
    cmp  al, '/'
    jne  .not_fslash
    mov  al, '\'
.not_fslash:
    call upcase_al
    stosb
    jmp  short .copy_rest

.finish:
    xor  al, al
    stosb
    cmp  byte [canon_path], 0
    je   .err_path
    clc
    ret

.err_drive:
    mov  dx, msg_err_drive
    call print_str
    stc
    ret

.err_cwd:
    mov  dx, msg_err_cwd
    call print_str
    stc
    ret

.err_path:
    mov  dx, msg_err_open
    call print_str
    stc
    ret

; ============================================================================
; Recover True Pre-DOS ROM BIOS INT 13h Vector
;   1. DOS 3.30+ INT 2Fh AH=13h (immediately restoring DOS's vectors!)
;   2. IVT[0x13] if segment >= 0xC000
;   3. Fallback F000:EC59 (IBM PS/2 Model 25 ROM BIOS)
; ============================================================================
recover_rom_int13:
    ; Verify IVT[0x2F] is non-zero before invoking INT 2Fh
    push es
    xor  ax, ax
    mov  es, ax
    mov  ax, [es:0x2F*4]
    or   ax, [es:0x2F*4+2]
    pop  es
    jz   .try_ivt

    push ds
    push es
    push cs
    pop  ds
    push cs
    pop  es
    mov  dx, .dummy_int13
    mov  bx, .dummy_int13
    mov  ax, 0x1300
    int  0x2F                   ; swaps DS:DX and ES:BX with DOS internal vecs
    push es                     ; save returned boot-time INT 13h seg
    push bx                     ; save returned boot-time INT 13h off
    ; Immediately call INT 2Fh AH=13h again with returned DS:DX & ES:BX to
    ; restore DOS's internal state completely untouched!
    mov  ax, 0x1300
    int  0x2F
    pop  bx
    pop  ax
    pop  es
    pop  ds

    cmp  ax, 0xC000
    jae  .use_vec

.try_ivt:
    push es
    xor  ax, ax
    mov  es, ax
    mov  bx, [es:0x13*4]
    mov  ax, [es:0x13*4+2]
    pop  es
    cmp  ax, 0xC000
    jae  .use_vec

    ; Final fallback: IBM PS/2 Model 25 ROM BIOS INT 13h = F000:EC59
    mov  ax, ROM_SEG
    mov  bx, ROM_INT13_OFF

.use_vec:
    mov  [rom_int13_off], bx
    mov  [rom_int13_seg], ax
    ret

.dummy_int13:
    iret

; ============================================================================
; Query physical HDD DL=80h geometry via recovered ROM INT 13h AH=08h
; ============================================================================
query_hdd_geometry:
    push es
    push di
    mov  ah, 0x08
    mov  dl, 0x80
    xor  di, di
    mov  es, di
    pushf
    call far [rom_int13_off]
    pop  di
    pop  es
    jc   .err
    and  cl, 0x3F
    jz   .err
    xor  ah, ah
    mov  al, cl
    mov  [hdd_spt], ax
    xor  ah, ah
    mov  al, dh
    inc  ax                     ; heads = max_head + 1 (1..256)
    mov  [hdd_heads], ax
    clc
    ret
.err:
    mov  dx, msg_err_hdd_geom
    call print_str
    stc
    ret

; ============================================================================
; Overflow-safe 32-bit unsigned division: (DX:AX) / BX -> q=DX:AX, rem=BX
; Clobbers: CX
; ============================================================================
div32_16:
    push ax
    mov  ax, dx
    xor  dx, dx
    div  bx
    mov  cx, ax
    pop  ax
    div  bx
    mov  bx, dx
    mov  dx, cx
    ret

; ============================================================================
; Read 1 sector from physical HDD DL=80h via recovered ROM INT 13h
; Input:  DX:AX = 32-bit physical LBA, ES:BX = 512-byte destination buffer
; Output: CF=0 on success, CF=1 on failure (preserves ES, BX, SI, DI)
; ============================================================================
read_hdd_sector:
    push bx
    push cx
    push dx
    push si
    push di
    push es

    mov  di, bx                 ; DI = dest buffer offset
    ; Convert DX:AX (phys_lba) -> (p_cyl, p_head, p_sec)
    mov  bx, [hdd_spt]
    call div32_16               ; DX:AX = track, BX = sec0
    inc  bl
    mov  [psec_tmp], bl
    mov  bx, [hdd_heads]
    call div32_16               ; DX:AX = p_cyl, BX = p_head
    test dx, dx
    jnz  .fail
    cmp  ax, 1024
    jae  .fail

    mov  ch, al                 ; CH = cyl low 8
    mov  cl, ah                 ; CL bits 1..0 = cyl high 2
    and  cl, 0x03
    ror  cl, 1
    ror  cl, 1                  ; CL bits 7..6 = cyl high 2
    or   cl, [psec_tmp]         ; CL bits 5..0 = sec (1..63)
    mov  dh, bl                 ; DH = head
    mov  dl, 0x80               ; DL = HDD 0
    mov  bx, di                 ; ES:BX = dest buffer

    mov  si, 3                  ; up to 3 attempts
.retry:
    push cx
    push dx
    push bx
    push es
    mov  ax, 0x0201             ; AH=02h Read, AL=1 sector
    pushf
    call far [rom_int13_off]
    pop  es
    pop  bx
    pop  dx
    pop  cx
    jnc  .ok
    dec  si
    jz   .fail
    push cx
    push dx
    push bx
    push es
    xor  ah, ah                 ; AH=00h Reset HDD
    mov  dl, 0x80
    pushf
    call far [rom_int13_off]
    pop  es
    pop  bx
    pop  dx
    pop  cx
    jmp  short .retry

.ok:
    pop  es
    pop  di
    pop  si
    pop  dx
    pop  cx
    pop  bx
    clc
    ret

.fail:
    pop  es
    pop  di
    pop  si
    pop  dx
    pop  cx
    pop  bx
    stc
    ret

; ============================================================================
; Parse MBR (LBA 0) -> find active (or first) FAT12/FAT16 partition
; ============================================================================
parse_mbr:
    xor  ax, ax
    xor  dx, dx
    mov  bx, sec_buf
    call read_hdd_sector
    jc   .err_io

    cmp  word [sec_buf + 0x1FE], 0xAA55
    jne  .err_mbr

    ; Pass 1: active FAT12/FAT16 partition; Pass 2: any FAT12/FAT16 partition
    xor  di, di                 ; DI = first matching FAT entry (fallback)
    mov  si, sec_buf + 0x1BE
    mov  cx, 4
.scan:
    mov  al, [si + 4]           ; partition type
    cmp  al, 0x01               ; FAT12
    je   .is_fat
    cmp  al, 0x04               ; FAT16 < 32M
    je   .is_fat
    cmp  al, 0x06               ; FAT16B
    je   .is_fat
    cmp  al, 0x0E               ; FAT16 LBA
    jne  .next
.is_fat:
    test di, di
    jnz  .chk_active
    mov  di, si                 ; remember first FAT partition
.chk_active:
    cmp  byte [si], 0x80        ; active/bootable?
    jne  .next
    mov  di, si
    jmp  short .found
.next:
    add  si, 16
    loop .scan

    test di, di
    jz   .err_mbr
.found:
    mov  ax, [di + 8]
    mov  dx, [di + 10]
    mov  [part_lba_lo], ax
    mov  [part_lba_hi], dx
    clc
    ret

.err_io:
    mov  dx, msg_err_hdd_io
    call print_str
    stc
    ret
.err_mbr:
    mov  dx, msg_err_mbr
    call print_str
    stc
    ret

; ============================================================================
; Parse Partition VBR/BPB at part_lba -> compute FAT/Root/Data LBAs & FAT12/16
; ============================================================================
parse_vbr:
    mov  ax, [part_lba_lo]
    mov  dx, [part_lba_hi]
    mov  bx, sec_buf
    call read_hdd_sector
    jc   .err_io

    cmp  word [sec_buf + 0x1FE], 0xAA55
    jne  .err_bpb
    cmp  word [sec_buf + 0x0B], SEC_SIZE
    jne  .err_bpb

    xor  ah, ah
    mov  al, [sec_buf + 0x0D]   ; sectors per cluster
    test al, al
    jz   .err_bpb
    mov  [bpb_spc], ax

    mov  ax, [sec_buf + 0x0E]   ; reserved sectors
    test ax, ax
    jz   .err_bpb
    mov  [bpb_rsvd], ax

    xor  ah, ah
    mov  al, [sec_buf + 0x10]   ; number of FATs
    test al, al
    jz   .err_bpb
    mov  [bpb_nfats], ax

    mov  ax, [sec_buf + 0x11]   ; root directory entries
    test ax, ax
    jz   .err_bpb
    mov  [bpb_root_ent], ax

    mov  ax, [sec_buf + 0x16]   ; sectors per FAT
    test ax, ax
    jz   .err_bpb
    mov  [bpb_spf], ax

    ; fat_lba = part_lba + bpb_rsvd
    mov  ax, [part_lba_lo]
    mov  dx, [part_lba_hi]
    add  ax, [bpb_rsvd]
    adc  dx, 0
    mov  [fat_lba_lo], ax
    mov  [fat_lba_hi], dx

    ; root_lba = fat_lba + (bpb_nfats * bpb_spf)
    mov  ax, [bpb_nfats]
    mul  word [bpb_spf]         ; DX:AX = total FAT sectors
    add  ax, [fat_lba_lo]
    adc  dx, [fat_lba_hi]
    mov  [root_lba_lo], ax
    mov  [root_lba_hi], dx

    ; root_secs = (bpb_root_ent + 15) >> 4
    mov  ax, [bpb_root_ent]
    add  ax, 15
    mov  cl, 4
    shr  ax, cl
    mov  [root_secs], ax

    ; data_lba = root_lba + root_secs
    add  ax, [root_lba_lo]
    mov  dx, [root_lba_hi]
    adc  dx, 0
    mov  [data_lba_lo], ax
    mov  [data_lba_hi], dx

    ; Determine FAT12 vs FAT16: data_clusters = data_secs / bpb_spc
    mov  ax, [sec_buf + 0x13]   ; total sectors 16-bit
    xor  dx, dx
    test ax, ax
    jnz  .got_tot
    mov  ax, [sec_buf + 0x20]   ; total sectors 32-bit
    mov  dx, [sec_buf + 0x22]
.got_tot:
    ; Subtract metadata sectors = data_lba - part_lba
    mov  bx, [data_lba_lo]
    mov  cx, [data_lba_hi]
    sub  bx, [part_lba_lo]
    sbb  cx, [part_lba_hi]
    sub  ax, bx
    sbb  dx, cx                 ; DX:AX = data_secs
    jc   .err_bpb

    mov  bx, [bpb_spc]
    call div32_16               ; DX:AX = data_clusters
    test dx, dx
    jnz  .fat16
    cmp  ax, 4085
    jae  .fat16
    mov  byte [is_fat16], 0
    jmp  short .done
.fat16:
    mov  byte [is_fat16], 1
.done:
    mov  word [fat_cache_sec], 0xFFFF
    clc
    ret

.err_io:
    mov  dx, msg_err_hdd_io
    call print_str
    stc
    ret
.err_bpb:
    mov  dx, msg_err_bpb
    call print_str
    stc
    ret

; ============================================================================
; Compute 32-bit LBA of cluster AX -> DX:AX = data_lba + (AX - 2) * bpb_spc
; ============================================================================
cluster_to_lba:
    sub  ax, 2
    mul  word [bpb_spc]         ; DX:AX = (clus - 2) * bpb_spc
    add  ax, [data_lba_lo]
    adc  dx, [data_lba_hi]
    ret

; ============================================================================
; Load FAT sector AX into fat_buf (cached via fat_cache_sec)
; Output: CF=0 ok, CF=1 I/O error
; ============================================================================
load_fat_sector:
    cmp  ax, [fat_cache_sec]
    je   .hit
    push ax
    push bx
    push dx
    xor  dx, dx
    add  ax, [fat_lba_lo]
    adc  dx, [fat_lba_hi]
    mov  bx, fat_buf
    call read_hdd_sector
    pop  dx
    pop  bx
    pop  ax
    jc   .err
    mov  [fat_cache_sec], ax
.hit:
    clc
    ret
.err:
    mov  word [fat_cache_sec], 0xFFFF
    stc
    ret

; ============================================================================
; Read next cluster in FAT12 or FAT16 chain
; Input:  AX = current cluster (>= 2)
; Output: CF=0 -> AX = next cluster (valid); CF=1 -> EOF/bad/error
;         (AH=0xFF if I/O error, else normal EOF/bad)
; ============================================================================
get_next_cluster:
    push bx
    push cx
    push dx

    cmp  byte [is_fat16], 0
    je   .fat12

    ; ---- FAT16: 256 entries per 512-byte sector ----
    mov  bx, ax
    mov  al, ah
    xor  ah, ah                 ; AX = cluster >> 8 = fat_sec
    call load_fat_sector
    jc   .io_err
    and  bx, 0x00FF
    shl  bx, 1                  ; BX = byte offset in fat_buf (0..510)
    mov  ax, [fat_buf + bx]
    cmp  ax, 0xFFF0
    jae  .eof
    cmp  ax, 2
    jb   .eof
    jmp  short .valid

.fat12:
    ; ---- FAT12: byte_pos = cluster + (cluster >> 1) ----
    mov  [fat_orig_clus], ax
    mov  bx, ax
    shr  bx, 1
    add  bx, ax                 ; BX = byte_pos (0..6127)
    mov  ax, bx
    mov  al, ah
    xor  ah, ah
    shr  ax, 1                  ; AX = byte_pos >> 9 = fat_sec
    mov  [fat_cur_sec], ax
    and  bx, 0x01FF             ; BX = byte offset in fat_buf (0..511)
    call load_fat_sector
    jc   .io_err

    mov  al, [fat_buf + bx]
    cmp  bx, 511
    je   .fat12_split
    mov  ah, [fat_buf + bx + 1]
    jmp  short .fat12_unpack

.fat12_split:
    ; 12-bit FAT entry straddles FAT sector boundary!
    mov  [fat_lo_byte], al
    mov  ax, [fat_cur_sec]
    inc  ax
    call load_fat_sector
    jc   .io_err
    mov  al, [fat_lo_byte]
    mov  ah, [fat_buf]

.fat12_unpack:
    test word [fat_orig_clus], 1
    jnz  .fat12_odd
    and  ax, 0x0FFF
    jmp  short .fat12_chk
.fat12_odd:
    mov  cl, 4
    shr  ax, cl
.fat12_chk:
    cmp  ax, 0x0FF0
    jae  .eof
    cmp  ax, 2
    jb   .eof

.valid:
    pop  dx
    pop  cx
    pop  bx
    clc
    ret

.io_err:
    mov  dx, msg_err_hdd_io
    call print_str
.eof:
    pop  dx
    pop  cx
    pop  bx
    stc
    ret

; ============================================================================
; Walk canon_path across Root + Subdirectories to find file's first_cluster
; ============================================================================
locate_file_cluster:
    mov  word [cur_dir_clus], 0 ; 0 = root directory
    mov  si, canon_path

.comp_loop:
    ; Skip any consecutive '\'
.skip_bs:
    cmp  byte [si], '\'
    jne  .parse_comp
    inc  si
    jmp  short .skip_bs

.parse_comp:
    cmp  byte [si], 0
    je   .not_found

    ; Build 11-byte space-padded FAT 8.3 name in fat_name11
    mov  di, fat_name11
    mov  cx, 11
    mov  al, ' '
    rep  stosb

    mov  di, fat_name11
    xor  cx, cx                 ; base name char count (max 8)
.copy_base:
    mov  al, [si]
    test al, al
    jz   .comp_end
    cmp  al, '\'
    je   .comp_end
    cmp  al, '.'
    je   .got_dot
    inc  si
    cmp  cx, 8
    jae  .copy_base
    stosb
    inc  cx
    jmp  short .copy_base

.got_dot:
    inc  si                     ; skip '.'
    mov  di, fat_name11 + 8
    xor  cx, cx                 ; ext char count (max 3)
.copy_ext:
    mov  al, [si]
    test al, al
    jz   .comp_end
    cmp  al, '\'
    je   .comp_end
    inc  si
    cmp  cx, 3
    jae  .copy_ext
    stosb
    inc  cx
    jmp  short .copy_ext

.comp_end:
    ; Check whether another path component follows
    cmp  byte [si], '\'
    jne  .is_last
    inc  si
    cmp  byte [si], 0
    je   .is_last
    mov  byte [comp_is_last], 0
    mov  [comp_next_ptr], si
    jmp  short .search_dir
.is_last:
    mov  byte [comp_is_last], 1
    mov  [comp_next_ptr], si

.search_dir:
    ; Skip '.' component cleanly
    cmp  word [fat_name11], '. '
    jne  .do_search
    cmp  byte [comp_is_last], 0
    jne  .not_found
    mov  si, [comp_next_ptr]
    jmp  .comp_loop

.do_search:
    cmp  word [cur_dir_clus], 0
    jne  .search_subdir

    ; ---- Search fixed Root Directory (root_lba .. root_lba + root_secs - 1) ----
    mov  ax, [root_lba_lo]
    mov  dx, [root_lba_hi]
    mov  [tmp_lba_lo], ax
    mov  [tmp_lba_hi], dx
    mov  cx, [root_secs]
.root_sec_loop:
    push cx
    mov  ax, [tmp_lba_lo]
    mov  dx, [tmp_lba_hi]
    mov  bx, sec_buf
    call read_hdd_sector
    pop  cx
    jc   .io_err
    call scan_dir_sector
    cmp  al, 1                  ; 1 = matched!
    je   .matched
    cmp  al, 2                  ; 2 = end of directory (0x00 entry)
    je   .not_found
    add  word [tmp_lba_lo], 1
    adc  word [tmp_lba_hi], 0
    loop .root_sec_loop
    jmp  short .not_found

    ; ---- Search Subdirectory Cluster Chain ----
.search_subdir:
    mov  ax, [cur_dir_clus]
.sub_clus_loop:
    push ax
    call cluster_to_lba
    mov  [tmp_lba_lo], ax
    mov  [tmp_lba_hi], dx
    mov  cx, [bpb_spc]
.sub_sec_loop:
    push cx
    mov  ax, [tmp_lba_lo]
    mov  dx, [tmp_lba_hi]
    mov  bx, sec_buf
    call read_hdd_sector
    pop  cx
    jc   .sub_io_err
    call scan_dir_sector
    cmp  al, 1
    je   .sub_matched
    cmp  al, 2
    je   .sub_not_found
    add  word [tmp_lba_lo], 1
    adc  word [tmp_lba_hi], 0
    loop .sub_sec_loop

    pop  ax                     ; current dir cluster
    call get_next_cluster
    jnc  .sub_clus_loop
    jmp  short .not_found

.sub_io_err:
    pop  ax
.io_err:
    mov  dx, msg_err_hdd_io
    call print_str
    stc
    ret

.sub_not_found:
    pop  ax
.not_found:
    mov  dx, msg_err_notfound
    call print_str
    stc
    ret

.sub_matched:
    pop  ax                     ; discard saved cluster
.matched:
    ; DI points to matching 32-byte directory entry in sec_buf
    mov  al, [di + 0x0B]        ; attribute byte
    cmp  byte [comp_is_last], 0
    jne  .final_file

    ; Intermediate component must be a directory (attr & 0x10)
    test al, 0x10
    jz   .not_found
    mov  ax, [di + 0x1A]        ; subdirectory starting cluster
    mov  [cur_dir_clus], ax
    mov  si, [comp_next_ptr]
    jmp  near .comp_loop

.final_file:
    ; Target must NOT be a directory
    test al, 0x10
    jnz  .not_found
    mov  ax, [di + 0x1A]        ; file starting cluster
    cmp  ax, 2
    jb   .not_found
    mov  [first_cluster], ax
    clc
    ret

; Scan 16 directory entries in sec_buf for fat_name11
; Output: AL=0 not found in sector, AL=1 found (DI=entry ptr), AL=2 end-of-dir
scan_dir_sector:
    push bx
    push cx
    push si
    mov  bx, sec_buf
    mov  cx, 16
.ent_loop:
    mov  al, [bx]
    test al, al
    jz   .end_dir               ; 0x00 = no more entries
    cmp  al, 0xE5
    je   .next_ent              ; deleted entry
    test byte [bx + 0x0B], 0x08 ; volume label or LFN entry
    jnz  .next_ent

    push cx
    mov  si, fat_name11
    mov  di, bx
    mov  cx, 11
    repe cmpsb
    pop  cx
    je   .found
.next_ent:
    add  bx, 32
    loop .ent_loop
    xor  al, al                 ; not in this sector
    pop  si
    pop  cx
    pop  bx
    ret
.end_dir:
    mov  al, 2
    pop  si
    pop  cx
    pop  bx
    ret
.found:
    mov  di, bx                 ; DI = matching 32-byte entry
    mov  al, 1
    pop  si
    pop  cx
    pop  bx
    ret

; ============================================================================
; Walk FAT cluster chain & coalesce contiguous clusters into extent_buf
; Each extent (6 bytes): [start_lba_lo:u16, start_lba_hi:u16, sec_count:u16]
; ============================================================================
build_extent_table:
    mov  word [ext_count], 0
    mov  ax, [file_secs_lo]
    mov  dx, [file_secs_hi]
    mov  [rem_secs_lo], ax
    mov  [rem_secs_hi], dx

    mov  si, [first_cluster]    ; SI = current cluster
    mov  di, extent_buf         ; DI = write pointer for next extent

.clus_loop:
    ; Compute physical LBA of cluster SI -> DX:AX
    mov  ax, si
    call cluster_to_lba         ; DX:AX = clus_lba

    ; Determine sectors to take from this cluster = min(bpb_spc, rem_secs)
    mov  cx, [bpb_spc]
    cmp  word [rem_secs_hi], 0
    jne  .use_spc
    cmp  cx, [rem_secs_lo]
    jbe  .use_spc
    mov  cx, [rem_secs_lo]
.use_spc:
    ; Try to coalesce with previous extent at [di - 6] if ext_count > 0
    cmp  word [ext_count], 0
    je   .new_ext

    ; Check if prev.start_lba + prev.sec_count == clus_lba (DX:AX)
    mov  bx, [di - 6]           ; prev start_lo
    add  bx, [di - 2]           ; + prev sec_count
    push dx
    mov  dx, [di - 4]           ; prev start_hi
    adc  dx, 0
    cmp  bx, ax
    jne  .no_merge_pop
    pop  bx                     ; BX = clus_lba_hi
    cmp  dx, bx
    mov  dx, bx                 ; restore DX = clus_lba_hi
    jne  .new_ext

    ; Check prev.sec_count + CX <= 0xFFFF (no 16-bit overflow)
    mov  bx, [di - 2]
    add  bx, cx
    jc   .new_ext
    mov  [di - 2], bx           ; coalesced!
    jmp  short .advance_rem

.no_merge_pop:
    pop  dx
.new_ext:
    cmp  word [ext_count], MAX_EXTENTS
    jae  .err_frag
    mov  [di + 0], ax
    mov  [di + 2], dx
    mov  [di + 4], cx
    add  di, 6
    inc  word [ext_count]

.advance_rem:
    sub  [rem_secs_lo], cx
    sbb  word [rem_secs_hi], 0
    mov  ax, [rem_secs_lo]
    or   ax, [rem_secs_hi]
    jz   .done

    ; Advance to next cluster in FAT chain
    mov  ax, si
    call get_next_cluster
    jc   .err_trunc
    mov  si, ax
    jmp  short .clus_loop

.done:
    clc
    ret

.err_frag:
    mov  dx, msg_err_frag
    call print_str
    stc
    ret

.err_trunc:
    mov  dx, msg_err_trunc
    call print_str
    stc
    ret

; ============================================================================
; Read image sector 0, verify 0xAA55 boot signature, detect virtual CHS
; ============================================================================
verify_and_detect_geom:
    mov  ax, [extent_buf + 0]
    mov  dx, [extent_buf + 2]
    mov  bx, sec_buf
    call read_hdd_sector
    jc   .err_io

    cmp  word [sec_buf + 0x1FE], 0xAA55
    jne  .err_sig

    ; Match standard floppy sizes by sector count (file_secs_hi must be 0)
    cmp  word [file_secs_hi], 0
    jne  .try_bpb
    mov  ax, [file_secs_lo]

    cmp  ax, 720                ; 360 KB: 40/2/9, type 1
    jne  .chk_720k
    mov  word [v_cyls], 40
    mov  word [v_heads], 2
    mov  word [v_spt], 9
    mov  byte [v_type], 1
    clc
    ret

.chk_720k:
    cmp  ax, 1440               ; 720 KB: 80/2/9, type 3
    jne  .chk_1200k
    mov  word [v_cyls], 80
    mov  word [v_heads], 2
    mov  word [v_spt], 9
    mov  byte [v_type], 3
    clc
    ret

.chk_1200k:
    cmp  ax, 2400               ; 1.2 MB: 80/2/15, type 2
    jne  .chk_1440k
    mov  word [v_cyls], 80
    mov  word [v_heads], 2
    mov  word [v_spt], 15
    mov  byte [v_type], 2
    clc
    ret

.chk_1440k:
    cmp  ax, 2880               ; 1.44 MB: 80/2/18, type 4
    jne  .chk_2880k
    mov  word [v_cyls], 80
    mov  word [v_heads], 2
    mov  word [v_spt], 18
    mov  byte [v_type], 4
    clc
    ret

.chk_2880k:
    cmp  ax, 5760               ; 2.88 MB: 80/2/36, type 6
    jne  .try_bpb
    mov  word [v_cyls], 80
    mov  word [v_heads], 2
    mov  word [v_spt], 36
    mov  byte [v_type], 6
    clc
    ret

.try_bpb:
    ; Fallback: inspect sector 0 BPB (spt at +0x18, heads at +0x1A)
    mov  ax, [sec_buf + 0x18]   ; spt
    test ax, ax
    jz   .err_geom
    cmp  ax, 63
    ja   .err_geom
    mov  [v_spt], ax

    mov  bx, [sec_buf + 0x1A]   ; heads
    test bx, bx
    jz   .err_geom
    cmp  bx, 16
    ja   .err_geom
    mov  [v_heads], bx

    mul  bx                     ; AX = spt * heads (<= 1008)
    mov  bx, ax
    mov  ax, [file_secs_lo]
    mov  dx, [file_secs_hi]
    call div32_16               ; DX:AX = cyls
    test dx, dx
    jnz  .err_geom
    test ax, ax
    jz   .err_geom
    cmp  ax, 1024
    ja   .err_geom
    mov  [v_cyls], ax

    mov  byte [v_type], 4       ; default 1.44M CMOS type
    cmp  word [v_spt], 9
    ja   .ok_bpb
    mov  byte [v_type], 3
.ok_bpb:
    clc
    ret

.err_io:
    mov  dx, msg_err_hdd_io
    call print_str
    stc
    ret
.err_sig:
    mov  dx, msg_err_sig
    call print_str
    stc
    ret
.err_geom:
    mov  dx, msg_err_geom
    call print_str
    stc
    ret

; ============================================================================
; Diagnostics Printer
; ============================================================================
print_diagnostics:
    ; Image : <raw_path> (<size> bytes, C/H/S)
    mov  dx, msg_diag_img
    call print_str
    mov  si, raw_path
    call print_asciiz
    mov  dx, msg_lparen
    call print_str
    mov  ax, [file_size_lo]
    mov  dx, [file_size_hi]
    call print_u32
    mov  dx, msg_bytes_chs
    call print_str
    mov  ax, [v_cyls]
    call print_u16
    mov  dl, '/'
    call putch
    mov  ax, [v_heads]
    call print_u16
    mov  dl, '/'
    call putch
    mov  ax, [v_spt]
    call print_u16
    mov  dx, msg_rparen_nl
    call print_str

    ; Extents: <ext_count> (first LBA <lba>, boot sig 0xAA55 OK)
    mov  dx, msg_diag_ext
    call print_str
    mov  ax, [ext_count]
    call print_u16
    mov  dx, msg_first_lba
    call print_str
    mov  ax, [extent_buf + 0]
    mov  dx, [extent_buf + 2]
    call print_u32
    mov  dx, msg_sig_ok
    call print_str

    ; ROM 13h: <seg>:<off> (HDD 80h: <H>H/<S>S)
    mov  dx, msg_diag_rom
    call print_str
    mov  ax, [rom_int13_seg]
    call print_hex16
    mov  dl, ':'
    call putch
    mov  ax, [rom_int13_off]
    call print_hex16
    mov  dx, msg_hdd_geom
    call print_str
    mov  ax, [hdd_heads]
    call print_u16
    mov  dl, 'H'
    call putch
    mov  dl, '/'
    call putch
    mov  ax, [hdd_spt]
    call print_u16
    mov  dx, msg_s_rparen_nl
    call print_str

    ; Reserve: <res_seg>:0000 (4 KB, base RAM -> <kb> KB)
    mov  dx, msg_diag_res
    call print_str
    mov  ax, [res_seg_val]
    call print_hex16
    mov  dx, msg_res_tail
    call print_str
    mov  ax, [new_base_kb]
    call print_u16
    mov  dx, msg_kb_nl
    call print_str

    ; Options: /RO /LOCK /DRY (or none)
    mov  dx, msg_diag_opt
    call print_str
    xor  bl, bl
    cmp  byte [flag_ro], 0
    je   .opt_lock
    mov  dx, msg_opt_ro
    call print_str
    mov  bl, 1
.opt_lock:
    cmp  byte [flag_lock], 0
    je   .opt_dry
    mov  dx, msg_opt_lock
    call print_str
    mov  bl, 1
.opt_dry:
    cmp  byte [flag_dry], 0
    je   .opt_end
    mov  dx, msg_opt_dry
    call print_str
    mov  bl, 1
.opt_end:
    test bl, bl
    jnz  .opt_nl
    mov  dx, msg_opt_none
    call print_str
.opt_nl:
    mov  dx, msg_crlf
    call print_str
    ret

; ============================================================================
; Safe Pre-Boot Teardown, Resident Shim Installation, & Chainload
; ============================================================================
%define R_OFF(lbl) ((lbl) - r_base)

teardown_and_boot:
    ; Populate resident configuration block inside .COM before copying
    mov  ax, [rom_int13_off]
    mov  [res_src + R_OFF(r_orig_int13)], ax
    mov  ax, [rom_int13_seg]
    mov  [res_src + R_OFF(r_orig_int13) + 2], ax

    mov  ax, [hdd_spt]
    mov  [res_src + R_OFF(r_hdd_spt)], ax
    mov  ax, [hdd_heads]
    mov  [res_src + R_OFF(r_hdd_heads)], ax

    mov  ax, [v_cyls]
    mov  [res_src + R_OFF(r_v_cyls)], ax
    mov  ax, [v_heads]
    mov  [res_src + R_OFF(r_v_heads)], ax
    mov  ax, [v_spt]
    mov  [res_src + R_OFF(r_v_spt)], ax
    mov  [res_src + R_OFF(r_dpt_spt)], al

    mov  ax, [file_secs_lo]
    mov  [res_src + R_OFF(r_v_total_lo)], ax
    mov  ax, [file_secs_hi]
    mov  [res_src + R_OFF(r_v_total_hi)], ax

    mov  al, [v_type]
    mov  [res_src + R_OFF(r_v_type)], al
    mov  al, [flag_ro]
    mov  [res_src + R_OFF(r_flag_ro)], al
    mov  al, [flag_lock]
    mov  [res_src + R_OFF(r_flag_lock)], al
    mov  byte [res_src + R_OFF(r_last_stat)], 0
    mov  ax, [ext_count]
    mov  [res_src + R_OFF(r_ext_count)], ax

    ; ---- Point of no return: CLI, reserve 4 KB EBDA, copy shim, clean IVT ----
    cli
    cld

    ; Reserve 4 KB at top of conventional RAM ([0040:0013] -= 4)
    ; and ensure BDA equipment word bit 0 (floppy drive 0 present) is set
    mov  ax, 0x0040
    mov  es, ax
    mov  ax, [es:0x0013]
    sub  ax, 4
    mov  [es:0x0013], ax
    or   word [es:0x0010], 0x0001
    mov  cl, 6
    shl  ax, cl                 ; AX = res_seg = new_kb * 64
    mov  bp, ax                 ; BP = res_seg

    ; Copy resident code + data to res_seg:0000
    mov  es, bp
    mov  si, res_src
    xor  di, di
    mov  cx, RES_CODE_LEN
    rep  movsb

    ; Copy extent table to res_seg:RES_EXTENTS_OFF (0x0600)
    mov  si, extent_buf
    mov  di, RES_EXTENTS_OFF
    mov  ax, [ext_count]
    mov  cx, 6
    mul  cx                     ; AX = ext_count * 6 (<= 1536)
    mov  cx, ax
    rep  movsb

    ; Disarm COM1 UART interrupts and mask IRQ4 in master 8259 PIC
    mov  dx, 0x03F9             ; COM1 IER
    xor  al, al
    out  dx, al
    in   al, 0x21               ; master PIC IMR
    or   al, 0x10               ; mask IRQ4
    out  0x21, al
    mov  dx, 0x03FA             ; flush IIR
    in   al, dx
    mov  dx, 0x03FD             ; flush LSR
    in   al, dx
    mov  dx, 0x03F8             ; flush RBR
    in   al, dx

    ; Clean up low-RAM TSR vectors in IVT (0000:0000)
    xor  ax, ax
    mov  es, ax

    ; Redirect INT 1Ch, INT 0Ch, INT 1Bh to resident IRET stub
    mov  word [es:0x1C*4], R_OFF(r_iret_stub)
    mov  [es:0x1C*4 + 2], bp
    mov  word [es:0x0C*4], R_OFF(r_iret_stub)
    mov  [es:0x0C*4 + 2], bp
    mov  word [es:0x1B*4], R_OFF(r_iret_stub)
    mov  [es:0x1B*4 + 2], bp

    ; Restore hardware IRQ & BIOS vectors hooked in low RAM (< 0xC000) by
    ; PC-DOS 3.30 STACKS (INT 08h..0Fh, notably fixed-disk IRQ5 INT 0Dh and
    ; INT 15h on IBM PS/2 Model 25!), SideKick, KEYB, ANSI.SYS, or MON25.
    ; When the standard IBM ROM vector table at F000:FEF3 is present
    ; ([F000:FEF3] == 0xFEA5), read each vector's offset directly from ROM;
    ; otherwise fall back to the confirmed IBM PS/2 Model 25 ROM offsets.
    push ds
    mov  ax, ROM_SEG
    mov  ds, ax
    xor  dx, dx                 ; DL = 1 if F000:FEF3 table is valid
    cmp  word [0xFEF3], ROM_INT08_OFF
    jne  .no_rom_tbl
    mov  dl, 1
.no_rom_tbl:
    pop  ds                     ; DS = CS (transient .COM data)

    mov  si, rom_restore_tbl
.restore_lp:
    mov  al, [si]               ; AL = interrupt number (0 = end)
    test al, al
    jz   .restore_done
    mov  bx, [si + 1]           ; BX = fallback PS/2 Model 25 ROM offset
    add  si, 3

    ; For INT 0Dh (fixed-disk IRQ5), only restore into F000: when the HDD
    ; INT 13h itself lives in F000: (avoid clobbering an external C800: HDD).
    cmp  al, 0x0D
    jne  .chk_low
    cmp  word [rom_int13_seg], ROM_SEG
    jne  .restore_lp

.chk_low:
    xor  ah, ah
    mov  di, ax
    shl  di, 1
    shl  di, 1                  ; DI = vec * 4 (offset in IVT at ES=0000)
    cmp  word [es:di + 2], 0xC000
    jae  .restore_lp            ; already points into ROM / option ROM

    ; If F000:FEF3 table is valid, load exact motherboard ROM offset
    test dl, dl
    jz   .write_vec
    push ax
    sub  al, 8                  ; index = vec - 8
    shl  al, 1                  ; byte offset = (vec - 8) * 2
    mov  bx, ax
    push ds
    mov  ax, ROM_SEG
    mov  ds, ax
    mov  bx, [0xFEF3 + bx]      ; read ROM offset from F000:FEF3 table
    pop  ds
    pop  ax
    test bx, bx                 ; never install a 0000 offset
    jz   .restore_lp

.write_vec:
    mov  [es:di], bx
    mov  word [es:di + 2], ROM_SEG
    jmp  short .restore_lp
.restore_done:

    ; Point INT 1Eh (Diskette Parameter Table) to res_seg:r_dpt
    mov  word [es:0x1E*4], R_OFF(r_dpt)
    mov  [es:0x1E*4 + 2], bp

    ; Install resident INT 13h shim -> res_seg:r_int13_handler
    mov  word [es:0x13*4], R_OFF(r_int13_handler)
    mov  [es:0x13*4 + 2], bp

    ; Transfer control into high-memory trampoline (never overlaps 0000:7C00!)
    push bp                     ; target CS = res_seg
    mov  ax, R_OFF(r_boot_trampoline)
    push ax                     ; target IP = r_boot_trampoline
    retf

; ============================================================================
; Console Output Helpers (DOS INT 21h)
; ============================================================================
print_str:
    mov  ah, 0x09
    int  0x21
    ret

print_asciiz:
    push ax
    push dx
.lp:
    lodsb
    test al, al
    jz   .done
    mov  dl, al
    call putch
    jmp  short .lp
.done:
    pop  dx
    pop  ax
    ret

putch:
    push ax
    mov  ah, 0x02
    int  0x21
    pop  ax
    ret

print_u16:
    push dx
    xor  dx, dx
    call print_u32
    pop  dx
    ret

; Print unsigned 32-bit DX:AX in decimal
print_u32:
    push ax
    push bx
    push cx
    push dx
    push si
    xor  si, si                 ; digit count
.div_loop:
    mov  bx, 10
    call div32_16               ; DX:AX = quotient, BX = remainder (0..9)
    push bx
    inc  si
    mov  cx, ax
    or   cx, dx
    jnz  .div_loop
.out_loop:
    pop  dx
    add  dl, '0'
    call putch
    dec  si
    jnz  .out_loop
    pop  si
    pop  dx
    pop  cx
    pop  bx
    pop  ax
    ret

; Print 16-bit AX as 4 uppercase hex digits
print_hex16:
    push ax
    push bx
    push cx
    push dx
    mov  bx, ax
    mov  cx, 4
.hex_lp:
    ; Extract top nibble of BX using pure 8086 1-bit rotates
    rol  bx, 1
    rol  bx, 1
    rol  bx, 1
    rol  bx, 1
    mov  dl, bl
    and  dl, 0x0F
    add  dl, '0'
    cmp  dl, '9'
    jbe  .emit
    add  dl, 7
.emit:
    call putch
    loop .hex_lp
    pop  dx
    pop  cx
    pop  bx
    pop  ax
    ret

; ============================================================================
; Interactive Multi-OS Boot Menu (/MENU, /MENU=<cfgfile>, auto IMGBOOT.CFG)
; ============================================================================

; Probe whether default IMGBOOT.CFG exists in current directory.
; Output: CF=0 -> AX = open DOS handle; CF=1 -> not found
probe_default_cfg:
    mov  dx, str_default_cfg
    mov  ax, 0x3D00             ; open read-only
    int  0x21
    ret

; Explicit /MENU or /MENU=<cfgfile> entry point
run_menu_mode:
    mov  dx, [cfg_path_ptr]
    mov  ax, 0x3D00             ; open read-only
    int  0x21
    jnc  run_menu_with_handle
    mov  dx, msg_err_cfg_open
    call print_str
    stc
    ret

; Given open DOS file handle in AX, read config, parse, and run menu UI.
; Returns CF=0 with raw_path + flags populated, CF=1 on error,
; or terminates cleanly to DOS (4C00h) on ESC / EXIT entry.
run_menu_with_handle:
    call read_cfg_file
    jc   .err_read
    call parse_cfg_buf
    jc   .err_ret
    call menu_interact
    clc
    ret
.err_read:
    mov  dx, msg_err_cfg_read
    call print_str
.err_ret:
    stc
    ret

; Read up to CFG_MAX_BYTES (2048) from handle AX into cfg_buf, NUL-terminate, close
read_cfg_file:
    mov  bx, ax                 ; BX = file handle
    mov  di, cfg_buf
    mov  cx, CFG_MAX_BYTES
.rd_loop:
    test cx, cx
    jz   .rd_done
    push cx
    mov  dx, di
    mov  ah, 0x3F               ; DOS read file
    int  0x21
    pop  cx
    jc   .rd_err
    test ax, ax
    jz   .rd_done               ; EOF
    add  di, ax
    sub  cx, ax
    jmp  short .rd_loop
.rd_done:
    mov  byte [di], 0
    mov  ah, 0x3E               ; close handle
    int  0x21
    clc
    ret
.rd_err:
    mov  ah, 0x3E
    int  0x21
    stc
    ret

; Parse NUL-terminated cfg_buf:
;   Comments (# or ;), blank lines, DEFAULT=<n>, TIMEOUT=<secs>,
;   and up to 8 entries of Label|Path|Flags (Flags optional).
parse_cfg_buf:
    mov  word [cfg_default], 1
    mov  word [cfg_timeout], 0
    mov  byte [menu_count], 0
    mov  si, cfg_buf

.skip_lead:
    mov  al, [si]
    test al, al
    jz   .parse_done
    cmp  al, ' '
    je   .lead_inc
    cmp  al, 0x09
    je   .lead_inc
    cmp  al, 0x0D
    je   .lead_inc
    cmp  al, 0x0A
    jne  .got_line
.lead_inc:
    inc  si
    jmp  short .skip_lead

.got_line:
    ; Locate line end (NUL, CR, or LF) and NUL-terminate line in place
    mov  di, si
.find_eol:
    mov  al, [di]
    test al, al
    jz   .eol_eof
    cmp  al, 0x0D
    je   .eol_nl
    cmp  al, 0x0A
    je   .eol_nl
    inc  di
    jmp  short .find_eol
.eol_eof:
    mov  [cfg_next_line], di
    jmp  short .trim_eol
.eol_nl:
    mov  byte [di], 0
    lea  ax, [di + 1]
    mov  [cfg_next_line], ax
.trim_eol:
    call trim_trailing_di

    ; Ignore empty or comment (# / ;) lines
    mov  al, [si]
    test al, al
    jz   .adv_mid
    cmp  al, '#'
    je   .adv_mid
    cmp  al, ';'
    je   .adv_mid

    ; If line contains '|', parse as boot entry; else check KEY=VALUE directive
    mov  di, si
.scan_pipe:
    mov  al, [di]
    test al, al
    jz   .try_directive
    cmp  al, '|'
    je   .parse_entry
    inc  di
    jmp  short .scan_pipe

.adv_mid:
    jmp  near .advance_line

.try_directive:
    mov  di, si
.scan_eq:
    mov  al, [di]
    test al, al
    jz   .adv_mid
    cmp  al, '='
    je   .got_eq
    inc  di
    jmp  short .scan_eq
.got_eq:
    mov  byte [di], 0
    push di                     ; save '=' position
    call trim_trailing_di       ; trim trailing ws from key
    mov  di, sw_buf
    xor  cx, cx
.copy_key:
    lodsb
    test al, al
    jz   .key_done
    cmp  cx, 15
    jae  .key_overflow
    call upcase_al
    stosb
    inc  cx
    jmp  short .copy_key
.key_overflow:
    pop  di
    jmp  short .adv_mid
.key_done:
    xor  al, al
    stosb
    pop  si
    inc  si                     ; SI = start of value
.val_skip:
    mov  al, [si]
    cmp  al, ' '
    je   .val_inc
    cmp  al, 0x09
    jne  .val_chk
.val_inc:
    inc  si
    jmp  short .val_skip
.val_chk:
    push si
    mov  si, sw_buf
    mov  di, str_cfg_default
    call streq
    pop  si
    jc   .chk_timeout_key
    call parse_u16
    jc   .adv_mid
    mov  [cfg_default], ax
    jmp  short .adv_mid
.chk_timeout_key:
    push si
    mov  si, sw_buf
    mov  di, str_cfg_timeout
    call streq
    pop  si
    jc   .adv_mid
    call parse_u16
    jc   .adv_mid
    cmp  ax, 999
    jbe  .store_to
    mov  ax, 999
.store_to:
    mov  [cfg_timeout], ax
    jmp  short .adv_mid

.parse_entry:
    cmp  byte [menu_count], MAX_MENU_ENTRIES
    jae  .advance_line

    ; Field 1 (Label): SI..DI-1
    mov  byte [di], 0
    lea  ax, [di + 1]
    mov  [cfg_field2], ax
    call trim_trailing_di

    ; Field 2 (Path): skip leading ws, scan for optional second '|'
    push si                     ; save Field 1 ptr
    mov  si, [cfg_field2]
.f2_lead:
    mov  al, [si]
    cmp  al, ' '
    je   .f2_inc
    cmp  al, 0x09
    jne  .f2_scan
.f2_inc:
    inc  si
    jmp  short .f2_lead
.f2_scan:
    mov  [cfg_field2], si
    mov  di, si
.f2_pipe:
    mov  al, [di]
    test al, al
    jz   .f2_no_f3
    cmp  al, '|'
    je   .f2_got_f3
    inc  di
    jmp  short .f2_pipe
.f2_no_f3:
    mov  [cfg_field3], di       ; points to NUL (no flags)
    jmp  short .f2_trim
.f2_got_f3:
    mov  byte [di], 0
    lea  ax, [di + 1]
    mov  [cfg_field3], ax
.f2_trim:
    call trim_trailing_di
    cmp  byte [si], 0           ; reject entry with empty Path
    pop  si                     ; restore Field 1 ptr
    je   .advance_line

    ; Compute BX = menu_entries + menu_count * 128
    xor  ax, ax
    mov  al, [menu_count]
    mov  cl, 7
    shl  ax, cl
    add  ax, menu_entries
    mov  bx, ax

    ; Zero-initialize 128-byte entry struct
    push si
    mov  di, bx
    xor  al, al
    mov  cx, MENU_ENT_SIZE
    rep  stosb
    pop  si

    ; Copy Label (max 39 chars)
    lea  di, [bx + ENT_LABEL]
    mov  cx, 39
    call copy_bounded_str

    ; Copy Path (max 79 chars)
    mov  si, [cfg_field2]
    lea  di, [bx + ENT_PATH]
    mov  cx, 79
    call copy_bounded_str

    ; Detect special EXIT path (case-insensitive)
    lea  si, [bx + ENT_PATH]
    mov  di, str_kw_exit
    call streq_ci
    jc   .not_exit_ent
    mov  byte [bx + ENT_IS_EXIT], 1
.not_exit_ent:

    ; Parse optional Flags field (/RO, /LOCK, /DRY)
    mov  si, [cfg_field3]
    call parse_entry_flags

    inc  byte [menu_count]

.advance_line:
    mov  si, [cfg_next_line]
    jmp  near .skip_lead

.parse_done:
    cmp  byte [menu_count], 0
    je   .err_empty
    ; Clamp 1-based cfg_default into 0-based menu_sel (0..menu_count-1)
    xor  ax, ax
    mov  al, [menu_count]
    mov  bx, [cfg_default]
    cmp  bx, 1
    jb   .def_one
    cmp  bx, ax
    ja   .def_one
    dec  bl
    mov  [menu_sel], bl
    clc
    ret
.def_one:
    mov  byte [menu_sel], 0
    clc
    ret
.err_empty:
    mov  dx, msg_err_cfg_empty
    call print_str
    stc
    ret

; Trim trailing spaces/tabs before DI (stopping at SI), writing NUL
trim_trailing_di:
.lp:
    cmp  di, si
    jbe  .done
    mov  al, [di - 1]
    cmp  al, ' '
    je   .back
    cmp  al, 0x09
    jne  .done
.back:
    dec  di
    mov  byte [di], 0
    jmp  short .lp
.done:
    ret

; Copy NUL-terminated DS:SI to ES:DI (at most CX chars), always NUL-terminating
copy_bounded_str:
.lp:
    test cx, cx
    jz   .done
    lodsb
    test al, al
    jz   .done
    stosb
    dec  cx
    jmp  short .lp
.done:
    xor  al, al
    stosb
    ret

; Case-insensitive compare NUL-terminated DS:SI against uppercase ES:DI
; Output: CF=0 if equal, CF=1 if different
streq_ci:
.lp:
    mov  al, [si]
    call upcase_al
    cmp  al, [di]
    jne  .ne
    test al, al
    jz   .eq
    inc  si
    inc  di
    jmp  short .lp
.eq:
    clc
    ret
.ne:
    stc
    ret

; Parse unsigned decimal integer at DS:SI -> AX (CF=0 if >= 1 digit, else CF=1)
parse_u16:
    push bx
    push cx
    push dx
    xor  ax, ax
    xor  cx, cx
.lp:
    mov  bl, [si]
    cmp  bl, '0'
    jb   .done
    cmp  bl, '9'
    ja   .done
    mov  dx, 10
    mul  dx
    sub  bl, '0'
    xor  bh, bh
    add  ax, bx
    inc  si
    inc  cx
    jmp  short .lp
.done:
    test cx, cx
    jz   .err
    pop  dx
    pop  cx
    pop  bx
    clc
    ret
.err:
    pop  dx
    pop  cx
    pop  bx
    stc
    ret

; Parse entry flags string at DS:SI into bitmask [BX + ENT_FLAGS]
parse_entry_flags:
.next:
    mov  al, [si]
    test al, al
    jz   .done
    cmp  al, ' '
    je   .skip
    cmp  al, 0x09
    je   .skip
    cmp  al, '/'
    je   .skip
    mov  di, sw_buf
    xor  cx, cx
.copy:
    mov  al, [si]
    test al, al
    jz   .tok_end
    cmp  al, ' '
    je   .tok_end
    cmp  al, 0x09
    je   .tok_end
    cmp  al, '/'
    je   .tok_end
    inc  si
    cmp  cx, 15
    jae  .copy
    call upcase_al
    stosb
    inc  cx
    jmp  short .copy
.tok_end:
    xor  al, al
    stosb
    push si
    mov  si, sw_buf
    mov  di, str_sw_ro
    call streq
    jc   .chk_l
    or   byte [bx + ENT_FLAGS], FLAG_BIT_RO
    jmp  short .tok_done
.chk_l:
    mov  si, sw_buf
    mov  di, str_sw_lock
    call streq
    jc   .chk_d
    or   byte [bx + ENT_FLAGS], FLAG_BIT_LOCK
    jmp  short .tok_done
.chk_d:
    mov  si, sw_buf
    mov  di, str_sw_dry
    call streq
    jc   .tok_done
    or   byte [bx + ENT_FLAGS], FLAG_BIT_DRY
.tok_done:
    pop  si
    jmp  short .next
.skip:
    inc  si
    jmp  short .next
.done:
    ret

; ---- Interactive Menu Display & Keyboard/Timer Loop ----
menu_interact:
    mov  ax, [cfg_timeout]
    test ax, ax
    jz   .no_to_init
    mov  [rem_secs], ax
    mov  byte [timeout_active], 1
    mov  word [tick_accum], 0
    call read_bios_tick
    mov  [last_tick], ax
    jmp  short .do_draw
.no_to_init:
    mov  byte [timeout_active], 0

.do_draw:
    call draw_full_menu

.key_loop:
    cmp  byte [timeout_active], 0
    je   .wait_key_block

    ; Poll BIOS keyboard buffer (INT 16h AH=01h: ZF=1 if empty)
    mov  ah, 0x01
    int  0x16
    jz   .poll_timer

    ; Key waiting -> read via AH=00h and cancel countdown
    xor  ah, ah
    int  0x16
    push ax
    mov  byte [timeout_active], 0
    call clear_timeout_line
    pop  ax
    jmp  short .handle_key

.poll_timer:
    call read_bios_tick         ; AX = [0040:006C] (18.2 Hz)
    mov  bx, ax
    sub  ax, [last_tick]
    jz   .key_loop
    mov  [last_tick], bx
    cmp  ax, 180                ; guard midnight wrap jump
    jbe  .add_ticks
    mov  ax, 1
.add_ticks:
    add  [tick_accum], ax
.tick_step:
    cmp  word [tick_accum], 18
    jb   .key_loop
    sub  word [tick_accum], 18
    dec  word [rem_secs]
    jz   .select_boot           ; countdown expired -> auto-boot default
    call draw_timeout_line
    jmp  short .tick_step

.wait_key_block:
    xor  ah, ah                 ; BIOS INT 16h AH=00h blocking key wait
    int  0x16

.handle_key:
    cmp  al, 0x1B               ; ESC -> clean exit to DOS (rc=0)
    je   .exit_dos
    cmp  al, 0x0D               ; Enter -> boot selected entry
    je   .select_boot

    ; Quick boot digits '1'..'8'
    cmp  al, '1'
    jb   .chk_arrows
    cmp  al, '8'
    ja   .chk_arrows
    sub  al, '1'
    cmp  al, [menu_count]
    jae  .key_loop
    mov  bl, [menu_sel]
    mov  [menu_sel], al
    cmp  bl, al
    je   .select_boot
    push ax
    mov  al, bl
    call draw_menu_row
    pop  ax
    call draw_menu_row
    jmp  short .select_boot

.chk_arrows:
    cmp  ah, 0x48               ; Up arrow
    jne  .chk_down
    mov  al, [menu_sel]
    mov  bl, al
    test al, al
    jnz  .up_dec
    mov  al, [menu_count]
.up_dec:
    dec  al
    jmp  short .move_sel

.chk_down:
    cmp  ah, 0x50               ; Down arrow
    jne  .key_loop
    mov  al, [menu_sel]
    mov  bl, al
    inc  al
    cmp  al, [menu_count]
    jb   .move_sel
    xor  al, al

.move_sel:
    mov  [menu_sel], al
    cmp  al, bl
    je   .key_loop
    push ax
    mov  al, bl
    call draw_menu_row
    pop  ax
    call draw_menu_row
    call park_menu_cursor
    jmp  near .key_loop

.select_boot:
    call park_menu_cursor
    xor  ax, ax
    mov  al, [menu_sel]
    mov  cl, 7
    shl  ax, cl
    add  ax, menu_entries
    mov  si, ax

    ; Special EXIT path returns cleanly to DOS without touching IVT/RAM
    cmp  byte [si + ENT_IS_EXIT], 0
    jne  .exit_dos

    ; Copy chosen path into raw_path
    push si
    add  si, ENT_PATH
    mov  di, raw_path
    mov  cx, 126
    call copy_bounded_str
    pop  si

    ; Merge entry flags (inheriting CLI /DRY, /RO, /LOCK if passed!)
    mov  al, [si + ENT_FLAGS]
    test al, FLAG_BIT_RO
    jz   .f_lock
    mov  byte [flag_ro], 1
.f_lock:
    test al, FLAG_BIT_LOCK
    jz   .f_dry
    mov  byte [flag_lock], 1
.f_dry:
    test al, FLAG_BIT_DRY
    jz   .f_done
    mov  byte [flag_dry], 1
.f_done:
    mov  byte [has_path], 1
    ret

.exit_dos:
    call park_menu_cursor
    mov  dx, msg_menu_exit
    call print_str
    mov  ax, 0x4C00
    int  0x21

; Read BIOS 18.2 Hz timer tick counter low word at 0040:006C -> AX
read_bios_tick:
    push es
    mov  ax, 0x0040
    mov  es, ax
    mov  ax, [es:0x006C]
    pop  es
    ret

; BIOS INT 10h helpers (preserve registers across authentic 8086 BIOS calls)
menu_set_cursor:
    push ax
    push bx
    mov  ah, 0x02
    xor  bh, bh
    int  0x10
    pop  bx
    pop  ax
    ret

menu_clear_screen:
    push ax
    push bx
    push cx
    push dx
    push bp                     ; original IBM PC BIOS INT 10h AH=06h clobbers BP
    mov  ax, 0x0600
    mov  bh, 0x07
    xor  cx, cx
    mov  dx, 0x184F
    int  0x10
    pop  bp
    xor  dx, dx
    call menu_set_cursor
    pop  dx
    pop  cx
    pop  bx
    pop  ax
    ret

; Fill 78 columns at row DH with space + attribute BL, leaving cursor at (DH, 0)
menu_fill_row:
    push ax
    push bx
    push cx
    push dx
    xor  dl, dl
    call menu_set_cursor
    mov  ax, 0x0920
    xor  bh, bh
    mov  cx, 78
    int  0x10
    pop  dx
    pop  cx
    pop  bx
    pop  ax
    ret

; Park cursor cleanly on the row below the menu footer
park_menu_cursor:
    push dx
    mov  dh, [menu_count]
    add  dh, 8
    xor  dl, dl
    call menu_set_cursor
    pop  dx
    ret

; Render the complete interactive boot menu
draw_full_menu:
    call menu_clear_screen

    ; Row 0: top border
    xor  dx, dx
    call menu_set_cursor
    mov  dl, '='
    call print_bar

    ; Row 1: highlighted title bar
    mov  dh, 1
    mov  bl, 0x70
    call menu_fill_row
    mov  dx, msg_menu_hdr
    call print_str

    ; Row 2: bottom border
    mov  dx, 0x0200
    call menu_set_cursor
    mov  dl, '='
    call print_bar

    ; Row 3: column header
    mov  dx, 0x0300
    call menu_set_cursor
    mov  dx, msg_menu_cols
    call print_str

    ; Rows 4 .. 4+menu_count-1: numbered boot entries
    xor  cx, cx
.ent_lp:
    cmp  cl, [menu_count]
    jae  .footer
    mov  al, cl
    call draw_menu_row
    inc  cl
    jmp  short .ent_lp

.footer:
    ; Row 4+menu_count+1: separator
    mov  dh, [menu_count]
    add  dh, 5
    xor  dl, dl
    call menu_set_cursor
    mov  dl, '-'
    call print_bar

    ; Row 4+menu_count+2: key legend
    mov  dh, [menu_count]
    add  dh, 6
    xor  dl, dl
    call menu_set_cursor
    mov  dx, msg_menu_keys1
    call print_str
    mov  dl, [menu_count]
    add  dl, '0'
    call putch
    mov  dx, msg_menu_keys2
    call print_str

    cmp  byte [timeout_active], 0
    je   .park
    call draw_timeout_line
    ret
.park:
    call park_menu_cursor
    ret

; Render single entry row AL (0..menu_count-1) with highlight if AL == menu_sel
draw_menu_row:
    push ax
    push bx
    push cx
    push dx
    push si

    mov  bh, al                 ; BH = entry index
    mov  dh, al
    add  dh, 4                  ; DH = screen row (4..11)
    mov  bl, 0x07
    cmp  bh, [menu_sel]
    jne  .attr_ok
    mov  bl, 0x70               ; reverse video highlight
.attr_ok:
    call menu_fill_row

    mov  dx, msg_menu_unsel
    cmp  bh, [menu_sel]
    jne  .pr_pfx
    mov  dx, msg_menu_sel
.pr_pfx:
    call print_str

    mov  dl, bh
    add  dl, '1'
    call putch
    mov  dx, msg_menu_dot
    call print_str

    ; SI = menu_entries + BH * 128
    xor  ax, ax
    mov  al, bh
    mov  cl, 7
    shl  ax, cl
    add  ax, menu_entries
    mov  si, ax

    ; Print fixed-width Label (26 chars) + "  " + fixed-width Path (28 chars)
    push si
    add  si, ENT_LABEL
    mov  cx, 26
    call print_padded
    pop  si

    mov  dl, ' '
    call putch
    call putch

    push si
    add  si, ENT_PATH
    mov  cx, 28
    call print_padded
    pop  si

    ; Print entry flags (use BL because INT 21h AH=09h clobbers AL!)
    mov  bl, [si + ENT_FLAGS]
    test bl, FLAG_BIT_RO
    jz   .fl_lock
    mov  dx, msg_opt_ro
    call print_str
.fl_lock:
    test bl, FLAG_BIT_LOCK
    jz   .fl_dry
    mov  dx, msg_opt_lock
    call print_str
.fl_dry:
    test bl, FLAG_BIT_DRY
    jz   .fl_end
    mov  dx, msg_opt_dry
    call print_str
.fl_end:
    mov  dx, msg_crlf
    call print_str

    pop  si
    pop  dx
    pop  cx
    pop  bx
    pop  ax
    ret

; Draw / refresh countdown status line at row 4 + menu_count + 3
draw_timeout_line:
    push ax
    push bx
    push dx
    mov  dh, [menu_count]
    add  dh, 7
    mov  bl, 0x07
    call menu_fill_row
    mov  dx, msg_menu_to1
    call print_str
    mov  dl, [menu_sel]
    add  dl, '1'
    call putch
    mov  dx, msg_menu_to2
    call print_str
    mov  ax, [rem_secs]
    call print_u16
    mov  dx, msg_menu_to3
    call print_str
    call park_menu_cursor
    pop  dx
    pop  bx
    pop  ax
    ret

; Clear countdown status line when cancelled by keypress
clear_timeout_line:
    push bx
    push dx
    mov  dh, [menu_count]
    add  dh, 7
    mov  bl, 0x07
    call menu_fill_row
    call park_menu_cursor
    pop  dx
    pop  bx
    ret

; Print at most CX chars from NUL-terminated DS:SI, space-padding to exact CX
print_padded:
    push ax
    push cx
    push dx
    push si
.lp:
    test cx, cx
    jz   .done
    mov  al, [si]
    test al, al
    jz   .pad
    mov  dl, al
    call putch
    inc  si
    dec  cx
    jmp  short .lp
.pad:
    mov  dl, ' '
    call putch
    dec  cx
    jnz  .pad
.done:
    pop  si
    pop  dx
    pop  cx
    pop  ax
    ret

; Print 78 copies of DL followed by CR/LF
print_bar:
    push cx
    push dx
    mov  cx, 78
.lp:
    call putch
    loop .lp
    mov  dx, msg_crlf
    call print_str
    pop  dx
    pop  cx
    ret

; ============================================================================
; Strings & Messages
; ============================================================================
str_sw_help:    db "?", 0
str_sw_ro:      db "RO", 0
str_sw_lock:    db "LOCK", 0
str_sw_dry:     db "DRY", 0
str_sw_menu:    db "MENU", 0
str_default_cfg: db "IMGBOOT.CFG", 0
str_cfg_default: db "DEFAULT", 0
str_cfg_timeout: db "TIMEOUT", 0
str_kw_exit:    db "EXIT", 0

; Hardware IRQ & BIOS service vectors to restore from F000:FEF3 (or Model 25
; ROM fallback) whenever hooked in low RAM (< 0xC000) by DOS STACKS / TSRs.
rom_restore_tbl:
    db 0x08
    dw ROM_INT08_OFF            ; F000:FEA5 (IRQ0 timer)
    db 0x09
    dw ROM_INT09_OFF            ; F000:E987 (IRQ1 keyboard)
    db 0x0A
    dw 0x104C                   ; F000:104C (IRQ2)
    db 0x0B
    dw 0x104C                   ; F000:104C (IRQ3 COM2)
    db 0x0D
    dw 0xF607                   ; F000:F607 (IRQ5 fixed disk)
    db 0x0E
    dw 0xEF57                   ; F000:EF57 (IRQ6 floppy)
    db 0x0F
    dw 0x104C                   ; F000:104C (IRQ7 LPT1)
    db 0x10
    dw ROM_INT10_OFF            ; F000:F065 (BIOS video)
    db 0x11
    dw 0xF84D                   ; F000:F84D (BIOS equipment)
    db 0x12
    dw 0xF841                   ; F000:F841 (BIOS memory size)
    db 0x14
    dw 0xE739                   ; F000:E739 (BIOS serial)
    db 0x15
    dw 0xF859                   ; F000:F859 (BIOS misc / INT 0Dh POST)
    db 0x16
    dw ROM_INT16_OFF            ; F000:E82E (BIOS keyboard)
    db 0x17
    dw 0xEFD2                   ; F000:EFD2 (BIOS printer)
    db 0x1A
    dw 0xFE6E                   ; F000:FE6E (BIOS time of day)
    db 0x00

msg_banner:
    db "IMGBOOT 2.0 - DOS HDD-Backed Floppy Chainloader", 13, 10, "$"
msg_usage:
    db "IMGBOOT 2.0 - DOS HDD-Backed Floppy Chainloader", 13, 10
    db "Usage: IMGBOOT <IMAGE_PATH> [/RO] [/LOCK] [/DRY]", 13, 10
    db "       IMGBOOT /MENU[=<CFGFILE>] [/RO] [/LOCK] [/DRY]", 13, 10
    db "  /MENU  Interactive multi-OS boot menu (default: IMGBOOT.CFG)", 13, 10
    db "  /RO    Write-protect virtual floppy A: (DL=00h)", 13, 10
    db "  /LOCK  Write-protect physical HDD C: (DL=80h)", 13, 10
    db "  /DRY   Resolve extents, verify image, exit to DOS", 13, 10, "$"

msg_menu_hdr:
    db "  IMGBOOT 2.0 - Multi-OS Boot Menu (IBM PS/2 & 8086 PC)", 13, 10, "$"
msg_menu_cols:
    db "   #  Boot Entry                  Image Path                   Flags", 13, 10, "$"
msg_menu_keys1:
    db "  Keys: [Up/Down] Select  [Enter] Boot  [1-$"
msg_menu_keys2:
    db "] Quick Boot  [ESC] Exit", 13, 10, "$"
msg_menu_sel:   db " > $"
msg_menu_unsel: db "   $"
msg_menu_dot:   db ". $"
msg_menu_to1:   db "  Auto-booting #$"
msg_menu_to2:   db " in $"
msg_menu_to3:   db "s (press any key to cancel)...", 13, 10, "$"
msg_menu_exit:  db "Returning to DOS.", 13, 10, "$"

msg_err_cfg_open:  db "Error: cannot open menu config file.", 13, 10, "$"
msg_err_cfg_read:  db "Error: cannot read menu config file.", 13, 10, "$"
msg_err_cfg_empty: db "Error: no valid boot entries in config file.", 13, 10, "$"

msg_diag_img:   db "Image   : $"
msg_lparen:     db " ($"
msg_bytes_chs:  db " bytes, CHS $"
msg_rparen_nl:  db ")", 13, 10, "$"
msg_diag_ext:   db "Extents : $"
msg_first_lba:  db " (first LBA $"
msg_sig_ok:     db ", boot sig 0xAA55 OK)", 13, 10, "$"
msg_diag_rom:   db "ROM 13h : $"
msg_hdd_geom:   db " (HDD 80h: $"
msg_s_rparen_nl: db "S)", 13, 10, "$"
msg_diag_res:   db "Reserved: $"
msg_res_tail:   db ":0000 (4 KB EBDA, base RAM -> $"
msg_kb_nl:      db " KB)", 13, 10, "$"
msg_diag_opt:   db "Flags   :$"
msg_opt_ro:     db " /RO$"
msg_opt_lock:   db " /LOCK$"
msg_opt_dry:    db " /DRY$"
msg_opt_none:   db " (none)$"
msg_crlf:       db 13, 10, "$"

msg_dry_ok:     db "Dry run OK - exiting cleanly to DOS.", 13, 10, "$"
msg_booting:    db "Installing 4 KB INT 13h shim and chainloading A:...", 13, 10, "$"

msg_err_open:     db "Error: cannot open image file.", 13, 10, "$"
msg_err_size:     db "Error: image size must be non-zero multiple of 512 bytes.", 13, 10, "$"
msg_err_drive:    db "Error: image file must reside on drive C:.", 13, 10, "$"
msg_err_cwd:      db "Error: cannot read current directory.", 13, 10, "$"
msg_err_hdd_geom: db "Error: ROM INT 13h AH=08h failed for HDD 80h.", 13, 10, "$"
msg_err_hdd_io:   db "Error: physical HDD 80h read failed.", 13, 10, "$"
msg_err_mbr:      db "Error: no valid FAT12/FAT16 partition in MBR.", 13, 10, "$"
msg_err_bpb:      db "Error: invalid FAT12/FAT16 BPB.", 13, 10, "$"
msg_err_notfound: db "Error: image path not found on FAT filesystem.", 13, 10, "$"
msg_err_frag:     db "Error: image exceeds 256 extents (too fragmented).", 13, 10, "$"
msg_err_trunc:    db "Error: truncated FAT cluster chain.", 13, 10, "$"
msg_err_sig:      db "Error: sector 0 missing 0xAA55 boot signature.", 13, 10, "$"
msg_err_geom:     db "Error: unrecognized floppy geometry.", 13, 10, "$"
msg_err_mem:      db "Error: insufficient conventional RAM.", 13, 10, "$"

; Label marking exact start of resident blob inside .COM image
res_src:

; ============================================================================
; Transient BSS Buffers (placed in RAM immediately after .COM image, no bloat)
; ============================================================================
bss_base        equ res_src + RES_CODE_LEN
sec_buf         equ bss_base + 0            ; 512 bytes
fat_buf         equ bss_base + 512          ; 512 bytes
extent_buf      equ bss_base + 1024         ; 1,536 bytes (256 * 6)
raw_path        equ bss_base + 2560         ; 128 bytes
cwd_buf         equ bss_base + 2688         ; 128 bytes
canon_path      equ bss_base + 2816         ; 256 bytes
fat_name11      equ bss_base + 3072         ; 16 bytes
sw_buf          equ bss_base + 3088         ; 16 bytes
cfg_path_buf    equ bss_base + 3104         ; 128 bytes (/MENU=<cfgfile>)
cfg_buf         equ bss_base + 3232         ; 2,050 bytes (2048 + NUL + pad)
menu_entries    equ bss_base + 5282         ; 1,024 bytes (8 * 128 bytes)

; ============================================================================
; Resident 4 KB EBDA Shim (copied to res_seg:0000; all data refs use R_OFF())
; ============================================================================
r_base:
; ---- Resident configuration block (populated by transient loader) ----
r_orig_int13:   dd 0            ; +0x00  original ROM INT 13h (off:seg)
r_hdd_spt:      dw 17           ; +0x04  physical HDD sectors/track
r_hdd_heads:    dw 4            ; +0x06  physical HDD heads
r_v_cyls:       dw 80           ; +0x08  virtual floppy cylinders
r_v_heads:      dw 2            ; +0x0A  virtual floppy heads
r_v_spt:        dw 18           ; +0x0C  virtual floppy sectors/track
r_v_total_lo:   dw 2880         ; +0x0E  virtual floppy total sectors (lo)
r_v_total_hi:   dw 0            ; +0x10  virtual floppy total sectors (hi)
r_ext_count:    dw 0            ; +0x12  number of 6-byte extents at 0x0600
r_v_type:       db 4            ; +0x14  CMOS drive type (1/2/3/4/6)
r_flag_ro:      db 0            ; +0x15  1 = virtual A: read-only (/RO)
r_flag_lock:    db 0            ; +0x16  1 = physical HDD 80h locked (/LOCK)
r_last_stat:    db 0            ; +0x17  last INT 13h status for DL=00h
r_save_ss:      dw 0            ; +0x18  caller SS during private-stack R/W
r_save_sp:      dw 0            ; +0x1A  caller SP during private-stack R/W
r_save_bp:      dw 0            ; +0x1C  caller BP during private-stack R/W

; Standard 11-byte IBM Diskette Base Parameter Table (returned by AH=08h/17h/18h)
r_dpt:
    db 0xDF                     ; +0  step rate / head unload
    db 0x02                     ; +1  head load / non-DMA
    db 0x25                     ; +2  motor off delay ticks
    db 0x02                     ; +3  bytes/sector code (2 = 512 bytes)
r_dpt_spt:
    db 18                       ; +4  sectors per track (patched dynamically)
    db 0x1B                     ; +5  gap length
    db 0xFF                     ; +6  data length
    db 0x54                     ; +7  gap length for format
    db 0xF6                     ; +8  format fill byte
    db 0x0F                     ; +9  head settle time (ms)
    db 0x08                     ; +10 motor start time (1/8 s)

; ---- Minimal IRET stub for disarmed INT 1Ch / 0Ch / 1Bh ----
r_iret_stub:
    iret

; ============================================================================
; Resident INT 13h Handler (res_seg:R_OFF(r_int13_handler))
; ============================================================================
r_int13_handler:
    cmp  dl, 0x00
    je   .virtual_floppy
    cmp  dl, 0x80
    jne  .chain_rom
    ; Enforce /LOCK write protection on physical HDD DL=80h
    cmp  byte [cs:R_OFF(r_flag_lock)], 0
    je   .chain_rom
    cmp  ah, 0x03               ; Write Sectors
    je   .hdd_write_prot
    cmp  ah, 0x05               ; Format Track
    je   .hdd_write_prot
    cmp  ah, 0x0B               ; Write Long
    je   .hdd_write_prot
.chain_rom:
    jmp  far [cs:R_OFF(r_orig_int13)]

.hdd_write_prot:
    push bp
    mov  bp, sp                 ; [bp+0]=BP, [bp+2]=IP, [bp+4]=CS, [bp+6]=FLAGS
    mov  ah, 0x03               ; Write Protected
    or   word [bp+6], 0x0001    ; CF = 1
    pop  bp
    iret

.virtual_floppy:
    push bp
    mov  bp, sp                 ; [bp+0]=BP, [bp+2]=IP, [bp+4]=CS, [bp+6]=FLAGS
    and  word [bp+6], 0xFFFE    ; default CF = 0

    cmp  ah, 0x00
    je   near r_fn_reset
    cmp  ah, 0x01
    je   near r_fn_status
    cmp  ah, 0x02
    je   near r_fn_rw
    cmp  ah, 0x03
    je   near r_fn_rw
    cmp  ah, 0x04
    je   near r_fn_verify
    cmp  ah, 0x05
    je   near r_fn_format
    cmp  ah, 0x08
    je   near r_fn_get_parms
    cmp  ah, 0x15
    je   near r_fn_dasd_type
    cmp  ah, 0x16
    je   near r_fn_change_line
    cmp  ah, 0x17
    je   near r_fn_set_media
    cmp  ah, 0x18
    je   near r_fn_set_media

    mov  ah, 0x01               ; Invalid function
    jmp  near r_finish_status

; ---- AH=00h: Reset Disk System ----
r_fn_reset:
    xor  ah, ah
    jmp  near r_finish_status

; ---- AH=01h: Get Status of Last Operation (returns AL=AH=last_stat) ----
r_fn_status:
    mov  al, [cs:R_OFF(r_last_stat)]
    mov  ah, al
    test al, al
    jz   .ok
    or   word [bp+6], 0x0001    ; CF = 1 if last_stat != 0
.ok:
    pop  bp
    iret

; ---- AH=04h: Verify Sectors ----
r_fn_verify:
    xor  ah, ah
    jmp  near r_finish_status

; ---- AH=05h: Format Track ----
r_fn_format:
    cmp  byte [cs:R_OFF(r_flag_ro)], 0
    je   .fmt_unsup
    mov  ah, 0x03               ; Write Protected
    jmp  near r_finish_status
.fmt_unsup:
    mov  ah, 0x01
    jmp  near r_finish_status

; ---- AH=08h: Get Drive Parameters ----
r_fn_get_parms:
    xor  ax, ax                 ; AH=0, AL=0
    xor  bh, bh
    mov  bl, [cs:R_OFF(r_v_type)] ; BL = CMOS drive type
    mov  cx, [cs:R_OFF(r_v_cyls)]
    dec  cx                     ; CX = max_cyl (0..1023)
    ; Pack CH = max_cyl[7:0], CL = spt[5:0] | (max_cyl[9:8] << 6)
    mov  dh, cl                 ; temp save max_cyl low 8
    mov  cl, ch
    and  cl, 0x03
    ror  cl, 1
    ror  cl, 1
    or   cl, [cs:R_OFF(r_v_spt)]
    mov  ch, dh
    mov  dh, [cs:R_OFF(r_v_heads)]
    dec  dh                     ; DH = max_head
    mov  dl, 0x01               ; DL = 1 floppy drive
    push cs
    pop  es
    mov  di, R_OFF(r_dpt)       ; ES:DI -> 11-byte DPT
    jmp  near r_finish_status

; ---- AH=15h: Get Disk Type (01h = floppy without change-line) ----
r_fn_dasd_type:
    mov  ah, 0x01
    mov  byte [cs:R_OFF(r_last_stat)], 0
    call r_clear_bda_stat
    pop  bp
    iret

; ---- AH=16h: Detect Disk Change (00h = not changed) ----
r_fn_change_line:
    xor  ah, ah
    jmp  near r_finish_status

; ---- AH=17h / AH=18h: Set DASD / Media Type ----
r_fn_set_media:
    push cs
    pop  es
    mov  di, R_OFF(r_dpt)
    xor  ah, ah
    jmp  near r_finish_status

; ---- AH=02h (Read) & AH=03h (Write) Sectors ----
; Stack frame off BP:
;   [bp-2]=BX, [bp-4]=CX, [bp-6]=DX, [bp-8]=SI, [bp-10]=DI,
;   [bp-12]=DS, [bp-14]=ES
;   [bp-16]=cmd (lo) / done_cnt (hi)
;   [bp-18]=remaining sectors
;   [bp-20]=virt_lba_lo, [bp-22]=virt_lba_hi
;   [bp-24]=cur_buf_es,  [bp-26]=cur_buf_bx
;   [bp-28]=phys_sec tmp
r_fn_rw:
    ; Enforce /RO on writes to DL=00h
    cmp  ah, 0x03
    jne  .chk_cnt
    cmp  byte [cs:R_OFF(r_flag_ro)], 0
    je   .chk_cnt
    mov  ah, 0x03               ; Write Protected
    xor  al, al
    jmp  near r_finish_status

.chk_cnt:
    test al, al
    jnz  .start_rw
    xor  ah, ah
    jmp  near r_finish_status

.start_rw:
    ; Switch to private 512-byte EBDA stack (res_seg:0x0E00..0x0FFF) so IMGBOOT
    ; + ROM INT 13h + IRQ5/INT 15h use only 8 bytes on the caller's stack
    ; (prevents ELKS 512-byte per-task KSTACK overflows on real hardware!).
    cli
    mov  [cs:R_OFF(r_save_ss)], ss
    mov  [cs:R_OFF(r_save_sp)], sp
    mov  [cs:R_OFF(r_save_bp)], bp
    mov  bp, cs
    mov  ss, bp
    mov  sp, RES_STACK_TOP
    mov  bp, sp                 ; BP = RES_STACK_TOP on private stack
    sti
    push bx
    push cx
    push dx
    push si
    push di
    push ds
    push es
    sub  sp, 14

    ; Save caller buffer ES:BX, command, and count
    mov  [bp-24], es            ; cur_buf_es
    mov  [bp-26], bx            ; cur_buf_bx
    mov  byte [bp-16], ah       ; cmd (0x02 or 0x03)
    mov  byte [bp-15], 0        ; done_count = 0
    xor  ah, ah
    mov  [bp-18], ax            ; remaining = AL

    push cs
    pop  ds                     ; DS = res_seg

    ; Validate & unpack CHS:
    ;   cyl  = CH | ((CL & 0xC0) << 2)
    ;   sec  = CL & 0x3F
    ;   head = DH
    mov  al, cl
    and  al, 0x3F
    jz   .err_sec_not_found
    xor  ah, ah
    cmp  ax, [R_OFF(r_v_spt)]
    ja   .err_sec_not_found
    mov  si, ax                 ; SI = sec (1..v_spt)

    xor  ah, ah
    mov  al, dh
    cmp  ax, [R_OFF(r_v_heads)]
    jae  .err_sec_not_found
    mov  di, ax                 ; DI = head

    ; 10-bit cylinder in AX (pure 8086)
    mov  al, ch
    mov  ah, cl
    and  ah, 0xC0
    rol  ah, 1
    rol  ah, 1
    cmp  ax, [R_OFF(r_v_cyls)]
    jae  .err_sec_not_found

    ; virt_lba = ((cyl * v_heads) + head) * v_spt + (sec - 1)
    mul  word [R_OFF(r_v_heads)] ; AX = cyl * v_heads
    add  ax, di                 ; + head
    mul  word [R_OFF(r_v_spt)]  ; DX:AX = track * v_spt
    dec  si                     ; sec - 1
    add  ax, si
    adc  dx, 0
    mov  [bp-20], ax            ; virt_lba_lo
    mov  [bp-22], dx            ; virt_lba_hi

.sec_loop:
    ; Bounds check virt_lba < r_v_total
    mov  ax, [bp-20]
    mov  dx, [bp-22]
    cmp  dx, [R_OFF(r_v_total_hi)]
    ja   .err_sec_not_found
    jb   .map_it
    cmp  ax, [R_OFF(r_v_total_lo)]
    jae  .err_sec_not_found

.map_it:
    ; Map virt_lba (DX:AX) -> phys_lba (DX:AX) via extent table at 0x0600
    call r_map_extent
    jc   .err_sec_not_found
    ; Save phys_lba temporarily in SI:DI while normalizing caller buffer
    mov  si, ax
    mov  di, dx

    ; Normalize cur_buf_es:cur_buf_bx so offset is in 0..15 (handles 64 KB wrap!)
    mov  ax, [bp-26]
    mov  cl, 4
    shr  ax, cl
    add  [bp-24], ax
    and  word [bp-26], 0x000F

    ; If WRITE (AH=03h), copy 512 B from caller buffer into bounce buffer
    cmp  byte [bp-16], 0x03
    jne  .build_chs
    push si
    push di
    push ds
    push cs
    pop  es
    mov  di, RES_BOUNCE_OFF
    mov  ds, [bp-24]
    mov  si, [bp-26]
    mov  cx, 256
    cld
    rep  movsw
    pop  ds
    pop  di
    pop  si

.build_chs:
    ; Convert phys_lba (DI:SI) -> physical HDD CHS using r_hdd_spt & r_hdd_heads
    mov  ax, si
    mov  dx, di
    mov  bx, [R_OFF(r_hdd_spt)]
    call r_div32_16             ; DX:AX = track, BX = sec0
    inc  bl
    mov  [bp-28], bl            ; save p_sec (1..63)
    mov  bx, [R_OFF(r_hdd_heads)]
    call r_div32_16             ; DX:AX = p_cyl, BX = p_head
    test dx, dx
    jnz  .err_sec_not_found
    cmp  ax, 1024
    jae  .err_sec_not_found

    mov  ch, al                 ; CH = p_cyl low 8
    mov  cl, ah                 ; CL bits 1..0 = p_cyl high 2
    and  cl, 0x03
    ror  cl, 1
    ror  cl, 1                  ; CL bits 7..6 = p_cyl high 2
    or   cl, [bp-28]            ; CL bits 5..0 = p_sec
    mov  dh, bl                 ; DH = p_head
    mov  dl, 0x80               ; DL = physical HDD 0

    ; Invoke recovered ROM INT 13h on bounce buffer (guaranteed DMA-safe!)
    push cs
    pop  es
    mov  bx, RES_BOUNCE_OFF
    mov  ah, [bp-16]            ; 0x02 (Read) or 0x03 (Write)
    mov  al, 0x01               ; 1 sector
    pushf
    call far [cs:R_OFF(r_orig_int13)]
    pushf
    push cs
    pop  ds                     ; defensively ensure DS = CS
    popf
    jc   .err_io

    ; If READ (AH=02h), copy 512 B from bounce buffer to caller buffer
    cmp  byte [bp-16], 0x02
    jne  .next_sec
    mov  es, [bp-24]
    mov  di, [bp-26]
    mov  si, RES_BOUNCE_OFF
    mov  cx, 256
    cld
    rep  movsw

.next_sec:
    add  word [bp-26], SEC_SIZE ; normalized offset <= 15 -> +512 never wraps!
    inc  byte [bp-15]           ; done_count++
    add  word [bp-20], 1        ; virt_lba++
    adc  word [bp-22], 0
    dec  word [bp-18]           ; remaining--
    jnz  near .sec_loop

    ; All sectors transferred cleanly
    xor  ah, ah
    mov  al, [bp-15]
    jmp  short .done_rw

.err_sec_not_found:
    mov  ah, 0x04               ; Sector not found
.err_io:
    mov  al, [bp-15]            ; sectors transferred before error

.done_rw:
    add  sp, 14
    pop  es
    pop  ds
    pop  di
    pop  si
    pop  dx
    pop  cx
    pop  bx
    ; Restore caller SS:SP and BP (for r_finish_status [bp+6] FLAGS & IRET)
    cli
    mov  ss, [cs:R_OFF(r_save_ss)]
    mov  sp, [cs:R_OFF(r_save_sp)]
    mov  bp, [cs:R_OFF(r_save_bp)]
    sti
    jmp  short r_finish_status

; ---- Common exit: save AH -> r_last_stat & BDA 0040:0041, set CF if AH!=0 ----
r_finish_status:
    mov  [cs:R_OFF(r_last_stat)], ah
    push ds
    push bx
    mov  bx, 0x0040
    mov  ds, bx
    mov  [0x0041], ah
    pop  bx
    pop  ds
    test ah, ah
    jz   .ok
    or   word [bp+6], 0x0001    ; CF = 1 in caller's saved FLAGS
.ok:
    pop  bp
    iret

r_clear_bda_stat:
    push ds
    push bx
    mov  bx, 0x0040
    mov  ds, bx
    mov  byte [0x0041], 0
    pop  bx
    pop  ds
    ret

; ---- Map virt_lba (DX:AX) -> phys_lba (DX:AX) through CS:0x0600 extent table ----
; Input:  DS=CS, DX:AX = virt_lba
; Output: CF=0 -> DX:AX = phys_lba; CF=1 -> out of bounds
r_map_extent:
    mov  si, RES_EXTENTS_OFF
    mov  cx, [R_OFF(r_ext_count)]
    jcxz .oob
.lp:
    mov  bx, [si + 4]           ; extent sec_count (u16)
    test dx, dx
    jnz  .sub_ext
    cmp  ax, bx
    jb   .hit
.sub_ext:
    sub  ax, bx
    sbb  dx, 0
    add  si, 6
    loop .lp
.oob:
    stc
    ret
.hit:
    add  ax, [si + 0]           ; DX is 0 here
    adc  dx, [si + 2]
    clc
    ret

; ---- Resident overflow-safe 32-bit/16-bit division: (DX:AX)/BX -> DX:AX, rem BX ----
r_div32_16:
    push ax
    mov  ax, dx
    xor  dx, dx
    div  bx
    mov  cx, ax
    pop  ax
    div  bx
    mov  bx, dx
    mov  dx, cx
    ret

; ============================================================================
; High-Memory Chainload Trampoline (runs inside res_seg, safe from 0000:7C00)
; ============================================================================
r_boot_trampoline:
    xor  ax, ax
    mov  ss, ax
    mov  sp, 0x7C00
    mov  ds, ax
    mov  es, ax
    sti

    ; Load virtual sector 0 (C=0, H=0, S=1, DL=00h) -> 0000:7C00 via INT 13h
    mov  bx, 0x7C00
    mov  ax, 0x0201
    mov  cx, 0x0001
    xor  dx, dx                 ; DH=0, DL=0x00
    int  0x13
    jc   .boot_fail

    ; Hand off to guest boot sector with canonical BIOS state (DL=0x00)
    cli
    xor  ax, ax
    xor  bx, bx
    xor  cx, cx
    xor  dx, dx                 ; DL = 0x00 (floppy drive A:)
    mov  ds, ax
    mov  es, ax
    mov  ss, ax
    mov  sp, 0x7C00
    sti
    jmp  0x0000:0x7C00

.boot_fail:
    cli
.halt:
    hlt
    jmp  short .halt

r_code_end:
RES_CODE_LEN    equ r_code_end - r_base
