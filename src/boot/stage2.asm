; Hunt OS - Stage 2 Bootloader (Commit 2: E820 & GDT Setup)
; Loaded by Stage 1 at 0x0000:0x7E00 in Real Mode (16-bit)
;
; References:
;   - ACPI Specification §15: INT 15h AX=E820h Memory Map
;   - Intel SDM Vol 3A §3.4.5: Segment Descriptors
;   - Intel SDM Vol 3A §3.5.1: LGDT Instruction
;   - OSDev Wiki: Detecting Memory (INT 15h E820)
;   - QEMU isa-debug-exit device (I/O port 0xF4)

bits 16
org 0x7E00

stage2_entry:
    cmp ax, 0x4855              ; 'HU' magic from Stage 1
    jne .invalid_magic

    mov [boot_drive], dl        ; Save boot drive

    mov si, msg_s2_entry
    call print_serial

    ; 1. Query E820 Memory Map (ACPI Spec §15)
    call detect_memory_e820
    jc .e820_error

    mov si, msg_e820_ok
    call print_serial

    ; Print number of E820 entries in hex
    mov al, [e820_count]
    call print_hex_byte
    mov si, msg_newline
    call print_serial

    ; 2. Load GDT (resolving H4: explicit align 4 before gdt_ptr)
    lgdt [gdt64_ptr]
    mov si, msg_gdt_ok
    call print_serial

    ; Trigger QEMU isa-debug-exit device on port 0xF4 with code 0x10 (exit code 33)
    mov dx, 0xF4
    mov al, 0x10
    out dx, al

.hang:
    cli
    hlt
    jmp .hang

.invalid_magic:
    mov si, err_s2_magic
    call print_serial
    jmp .hang

.e820_error:
    mov si, err_e820
    call print_serial
    jmp .hang

; ----------------------------------------------------------------------------
; E820 Memory Detection
; Outputs:
;   - [e820_count]: number of entries detected
;   - Entries stored at 0x0600 (each entry 24 bytes: 8 base, 8 len, 4 type, 4 ACPI ext)
; ----------------------------------------------------------------------------
detect_memory_e820:
    push es
    xor ax, ax
    mov es, ax
    mov di, 0x0600              ; Destination buffer at 0x0000:0x0600
    xor ebx, ebx                ; Continuation value (initially 0)
    xor bp, bp                  ; Entry count accumulator

.loop:
    mov eax, 0xE820
    mov edx, 0x534D4150         ; 'SMAP'
    mov ecx, 24                 ; Request 24 bytes (ACPI 3.0)
    mov dword [es:di + 20], 1   ; Force default ACPI 3.0 attr
    int 0x15
    jc .done                    ; Carry set -> end or error
    cmp eax, 0x534D4150         ; Must return 'SMAP' in EAX
    jne .error

    ; Validate entry length
    jcxz .skip_entry            ; If ECX == 0, ignore
    inc bp                      ; Count++
    add di, 24                  ; Advance pointer to next 24-byte entry

.skip_entry:
    test ebx, ebx               ; EBX == 0 means last entry
    jz .done
    cmp bp, 100                 ; Max 100 entries (buffer 2400 bytes, 0x0600..0x0F60)
    jae .done
    jmp .loop

.done:
    mov [e820_count], bp
    test bp, bp
    jz .error                   ; 0 entries is an error
    clc
    pop es
    ret

.error:
    stc
    pop es
    ret

; Print single character in AL to COM1
print_char:
    push dx
    push ax
    mov ah, al
.wait:
    mov dx, 0x3FD
    in al, dx
    test al, 0x20
    jz .wait
    mov dx, 0x3F8
    mov al, ah
    out dx, al
    pop ax
    pop dx
    ret

; Print AL as 2-character hex
print_hex_byte:
    push ax
    push cx
    mov cl, al
    shr al, 4
    call .nibble
    mov al, cl
    and al, 0x0F
    call .nibble
    pop cx
    pop ax
    ret
.nibble:
    add al, '0'
    cmp al, '9'
    jbe .out
    add al, 'A' - '0' - 10
.out:
    call print_char
    ret

print_serial:
    push ax
    push si
.loop:
    lodsb
    test al, al
    jz .done
    call print_char
    jmp .loop
.done:
    pop si
    pop ax
    ret

; ============================================================================
; Data Section & Global Descriptor Table
; ============================================================================
boot_drive: db 0
e820_count: dw 0

align 8
gdt64:
    dq 0                        ; 0x00: Null descriptor
.code64: equ $ - gdt64
    ; 0x08: 64-bit Code (Base=0, Limit=0, Access=0x9A, Flags=0x20)
    dq 0x00209A0000000000
.data64: equ $ - gdt64
    ; 0x10: 64-bit Data (Base=0, Limit=0, Access=0x92, Flags=0x00)
    dq 0x0000920000000000
.code32: equ $ - gdt64
    ; 0x18: 32-bit Protected Mode Code (Base=0, Limit=4GB, Access=0x9A, Flags=0xCF)
    dq 0x00CF9A000000FFFF
.data32: equ $ - gdt64
    ; 0x20: 32-bit Protected Mode Data (Base=0, Limit=4GB, Access=0x92, Flags=0xCF)
    dq 0x00CF92000000FFFF

align 4                         ; Audit H4 fix: Explicit alignment for 10-byte GDTR
gdt64_ptr:
    dw $ - gdt64 - 1
    dd gdt64                    ; In 16/32-bit mode, 32-bit base address

msg_s2_entry: db "[S2] Entered Stage 2 successfully", 0x0A, 0
msg_e820_ok:  db "[S2] E820 entries detected: 0x", 0
msg_gdt_ok:   db "[S2] GDT loaded successfully", 0x0A, 0
msg_newline:  db 0x0A, 0
err_s2_magic: db "[S2] ERR: Bad magic", 0x0A, 0
err_e820:     db "[S2] ERR: E820 failed", 0x0A, 0

; Pad Stage 2 to 32 sectors (16 KB)
times 16384-($-$$) db 0
