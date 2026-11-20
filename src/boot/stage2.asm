; Hunt OS - Stage 2 Bootloader (Commit 3: Protected Mode -> Paging -> Long Mode)
; Loaded by Stage 1 at 0x0000:0x7E00 in Real Mode (16-bit)
;
; References:
;   - ACPI Specification §15: INT 15h AX=E820h Memory Map
;   - Intel SDM Vol 3A §3.4.5: Segment Descriptors
;   - Intel SDM Vol 3A §4.5: 4-Level Paging
;   - Intel SDM Vol 3A §9.8.5: Initializing IA-32e Mode
;   - QEMU isa-debug-exit device (I/O port 0xF4)

bits 16
org 0x7E00

stage2_entry:
    cmp ax, 0x4855              ; 'HU' magic from Stage 1
    jne .invalid_magic

    mov [boot_drive], dl

    mov si, msg_s2_entry
    call print_serial

    ; 1. Query E820 Memory Map (ACPI Spec §15)
    call detect_memory_e820
    jc .e820_error

    mov si, msg_e820_ok
    call print_serial
    mov al, [e820_count]
    call print_hex_byte
    mov si, msg_newline
    call print_serial

    ; 2. Load GDT (Audit H4: explicit align 4 before gdt_ptr)
    lgdt [gdt64_ptr]
    mov si, msg_gdt_ok
    call print_serial

    ; 3. Transition to 32-bit Protected Mode
    mov si, msg_pmode_enter
    call print_serial

    cli
    mov eax, cr0
    or eax, 1                   ; CR0.PE = 1 (Protected Mode Enable)
    mov cr0, eax

    ; Far jump to 32-bit code segment (0x18)
    jmp 0x18:protected_mode_entry

.invalid_magic:
    mov si, err_s2_magic
    call print_serial
.hang:
    cli
    hlt
    jmp .hang

.e820_error:
    mov si, err_e820
    call print_serial
    jmp .hang

; ----------------------------------------------------------------------------
; E820 Memory Detection (16-bit)
; ----------------------------------------------------------------------------
detect_memory_e820:
    push es
    xor ax, ax
    mov es, ax
    mov di, 0x0600              ; Destination buffer at 0x0000:0x0600
    xor ebx, ebx
    xor bp, bp

.loop:
    mov eax, 0xE820
    mov edx, 0x534D4150         ; 'SMAP'
    mov ecx, 24
    mov dword [es:di + 20], 1
    int 0x15
    jc .done
    cmp eax, 0x534D4150
    jne .error

    jcxz .skip_entry
    inc bp
    add di, 24

.skip_entry:
    test ebx, ebx
    jz .done
    cmp bp, 100
    jae .done
    jmp .loop

.done:
    mov [e820_count], bp
    test bp, bp
    jz .error
    clc
    pop es
    ret

.error:
    stc
    pop es
    ret

; 16-bit Serial Routines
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
; 32-bit Protected Mode
; ============================================================================
bits 32
protected_mode_entry:
    ; Reload segment registers with 32-bit data descriptor (0x20)
    mov ax, 0x20
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    mov esp, 0x7C00

    ; ------------------------------------------------------------------------
    ; Audit C2 Fix: Explicit zeroing of page tables (0x2000..0x4FFF = 12 KB)
    ; ------------------------------------------------------------------------
    mov edi, 0x2000             ; PML4 at 0x2000, PDPT at 0x3000, PD at 0x4000
    mov ecx, 3072               ; 3072 * 4 bytes = 12288 bytes (3 pages)
    xor eax, eax
    cld
    rep stosd

    ; ------------------------------------------------------------------------
    ; Setup 4-Level Paging (Intel SDM Vol 3A §4.5)
    ; ------------------------------------------------------------------------
    ; PML4[0] -> PDPT at 0x3000 (Present | Writable = 0x03)
    mov dword [0x2000], 0x3003
    mov dword [0x2004], 0

    ; PDPT[0] -> PD at 0x4000 (Present | Writable = 0x03)
    mov dword [0x3000], 0x4003
    mov dword [0x3004], 0

    ; ------------------------------------------------------------------------
    ; Audit C1 Fix: Add-accumulator instead of MUL ECX (avoids EDX clobber)
    ; Identity map 512 entries of 2MB huge pages = 1GB physical RAM
    ; ------------------------------------------------------------------------
    mov edi, 0x4000             ; PD table base
    mov eax, 0x83               ; Physical 0x0 | Present | Writable | Huge (bit 7)
    mov ecx, 512                ; 512 entries * 2MB = 1GB

.map_pd_loop:
    mov [edi], eax              ; Low 32 bits
    mov dword [edi + 4], 0      ; High 32 bits
    add eax, 0x200000           ; Add 2MB (no multiplication!)
    add edi, 8                  ; Next 64-bit page directory entry
    dec ecx
    jnz .map_pd_loop

    ; ------------------------------------------------------------------------
    ; Enable Long Mode (Intel SDM Vol 3A §9.8.5)
    ; ------------------------------------------------------------------------
    ; 1. Load CR3 with PML4 address (0x2000)
    mov eax, 0x2000
    mov cr3, eax

    ; 2. Enable PAE in CR4 (bit 5)
    mov eax, cr4
    or eax, 1 << 5
    mov cr4, eax

    ; 3. Enable IA-32e Mode in IA32_EFER MSR (0xC0000080, bit 8: LME)
    mov ecx, 0xC0000080
    rdmsr
    or eax, 1 << 8
    wrmsr

    ; 4. Enable Paging in CR0 (bit 31: PG, bit 0: PE)
    mov eax, cr0
    or eax, (1 << 31) | 1
    mov cr0, eax

    ; Far jump to 64-bit code segment (0x08)
    jmp 0x08:long_mode_entry

; ============================================================================
; 64-bit Long Mode
; ============================================================================
bits 64
long_mode_entry:
    ; Reload segment registers with 64-bit data descriptor (0x10)
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    mov rsp, 0x7C00

    ; Print Long Mode banner over serial COM1
    mov rsi, msg_long_mode
    call print_serial_64

    ; Trigger QEMU isa-debug-exit device on port 0xF4 with code 0x10 (exit code 33)
    mov dx, 0xF4
    mov al, 0x10
    out dx, al

.hang64:
    cli
    hlt
    jmp .hang64

print_serial_64:
.loop64:
    lodsb
    test al, al
    jz .done64
    mov cl, al

.wait64:
    mov dx, 0x3FD
    in al, dx
    test al, 0x20
    jz .wait64

    mov dx, 0x3F8
    mov al, cl
    out dx, al
    jmp .loop64
.done64:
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
    dd gdt64

msg_s2_entry:   db "[S2] Entered Stage 2 successfully", 0x0A, 0
msg_e820_ok:    db "[S2] E820 entries detected: 0x", 0
msg_gdt_ok:     db "[S2] GDT loaded successfully", 0x0A, 0
msg_pmode_enter:db "[S2] Switching to 32-bit Protected Mode", 0x0A, 0
msg_long_mode:  db "[S2] Entered 64-bit Long Mode successfully", 0x0A, 0
msg_newline:    db 0x0A, 0
err_s2_magic:   db "[S2] ERR: Bad magic", 0x0A, 0
err_e820:       db "[S2] ERR: E820 failed", 0x0A, 0

; Pad Stage 2 to 32 sectors (16 KB)
times 16384-($-$$) db 0
