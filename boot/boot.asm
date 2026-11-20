; Hunt OS Bootloader & 64-bit Entry Stub
; Architecture: x86_64
; References:
;   - Multiboot Specification: Magic 0x1BADB002
;   - Intel SDM Vol 2A: CPUID Instruction
;   - Intel SDM Vol 3A Section 4.5: 4-Level Paging
;   - Intel SDM Vol 3A Section 9.8.5: Initializing IA-32e Mode
;   - Intel SDM Vol 3A Section 3.4.5: Segment Descriptors
;   - OSDev Wiki: Serial Ports (16550 UART)
;   - QEMU isa-debug-exit device documentation

section .multiboot_header
align 4
    dd 0x1BADB002               ; Multiboot magic number
    dd 0x00000003               ; Flags: align modules at 4KB, provide memory map
    dd -(0x1BADB002 + 0x00000003) ; Checksum: -(magic + flags)

section .bss
align 4096
pml4_table:
    resb 4096
pdpt_table:
    resb 4096
pd_table:
    resb 4096
stack_bottom:
    resb 16384                  ; 16 KB initial stack
stack_top:

section .rodata
; Global Descriptor Table for 64-bit Long Mode (Intel SDM Vol 3A §3.4.5)
gdt64:
    dq 0                        ; Null descriptor
.code: equ $ - gdt64
    ; Base=0, Limit=0, Access=0x9A (Pr=1, DPL=00, S=1, Exec=1, R/W=1), Flags=0x20 (L=1, D=0)
    dq 0x00209A0000000000
.data: equ $ - gdt64
    ; Base=0, Limit=0, Access=0x92 (Pr=1, DPL=00, S=1, Exec=0, R/W=1), Flags=0x00
    dq 0x0000920000000000
.pointer:
    dw $ - gdt64 - 1
    dq gdt64

msg_boot:
    db "[HUNT-OS] Step 1: 64-bit long mode booted successfully", 0x0A, 0
msg_no_multiboot:
    db "ERR: Not booted by Multiboot loader", 0
msg_no_cpuid:
    db "ERR: CPUID not supported", 0
msg_no_long_mode:
    db "ERR: 64-bit Long Mode not supported", 0

section .text
bits 32
global _start
extern kmain

_start:
    ; Set up early stack
    mov esp, stack_top

    ; 1. Verify Multiboot Magic (EAX must be 0x2BADB002)
    cmp eax, 0x2BADB002
    jne .error_multiboot

    ; Save multiboot info pointer in EDI (first argument in System V AMD64 ABI)
    mov edi, ebx

    ; 2. Verify CPUID support (Intel SDM Vol 2A)
    call check_cpuid

    ; 3. Verify Long Mode support (Intel SDM Vol 2A)
    call check_long_mode

    ; 4. Set up 4-Level Paging (Intel SDM Vol 3A §4.5)
    call setup_page_tables

    ; 5. Enable Paging & IA-32e Long Mode (Intel SDM Vol 3A §9.8.5)
    call enable_paging

    ; 6. Load 64-bit GDT and jump to 64-bit code
    lgdt [gdt64.pointer]
    jmp gdt64.code:long_mode_entry

.error_multiboot:
    mov esi, msg_no_multiboot
    jmp error_hang

; Check if CPUID is supported by toggling EFLAGS.ID (bit 21)
check_cpuid:
    pushfd
    pop eax
    mov ecx, eax
    xor eax, 1 << 21            ; Toggle bit 21 (ID flag)
    push eax
    popfd
    pushfd
    pop eax
    push ecx
    popfd
    cmp eax, ecx
    je .no_cpuid
    ret
.no_cpuid:
    mov esi, msg_no_cpuid
    jmp error_hang

; Check if Extended CPUID & Long Mode (EDX bit 29) are supported
check_long_mode:
    mov eax, 0x80000000         ; Extended CPUID query
    cpuid
    cmp eax, 0x80000001
    jb .no_long_mode

    mov eax, 0x80000001         ; Extended Processor Info
    cpuid
    test edx, 1 << 29           ; Test LM bit (bit 29)
    jz .no_long_mode
    ret
.no_long_mode:
    mov esi, msg_no_long_mode
    jmp error_hang

; Setup identity mapping for the first 1GB using 2MB huge pages
setup_page_tables:
    ; PML4[0] -> PDPT
    mov eax, pdpt_table
    or eax, 0x03                ; Present | Writable
    mov [pml4_table], eax

    ; PDPT[0] -> PD
    mov eax, pd_table
    or eax, 0x03                ; Present | Writable
    mov [pdpt_table], eax

    ; Map 512 entries in PD (512 * 2MB = 1GB)
    mov ecx, 0                  ; Loop counter (0..511)
.map_pd_table:
    mov eax, 0x200000           ; 2MB
    mul ecx                     ; EAX = ecx * 2MB
    or eax, 0x83                ; Present | Writable | Huge Page (bit 7)
    mov [pd_table + ecx * 8], eax
    mov dword [pd_table + ecx * 8 + 4], 0

    inc ecx
    cmp ecx, 512
    jne .map_pd_table
    ret

; Enable PAE, LME, and Paging
enable_paging:
    ; 1. Load CR3 with PML4 address
    mov eax, pml4_table
    mov cr3, eax

    ; 2. Enable PAE in CR4 (bit 5)
    mov eax, cr4
    or eax, 1 << 5
    mov cr4, eax

    ; 3. Enable IA-32e mode in IA32_EFER MSR (0xC0000080, bit 8: LME)
    mov ecx, 0xC0000080
    rdmsr
    or eax, 1 << 8
    wrmsr

    ; 4. Enable Paging in CR0 (bit 31: PG, bit 0: PE)
    mov eax, cr0
    or eax, (1 << 31) | (1 << 0)
    mov cr0, eax
    ret

error_hang:
    ; Halt CPU on error
    cli
    hlt
    jmp error_hang

; ----------------------------------------------------------------------------
; 64-bit Long Mode Entry Point
; ----------------------------------------------------------------------------
bits 64
long_mode_entry:
    ; Reload segment registers with 64-bit data segment
    mov ax, gdt64.data
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax

    ; Initialize 64-bit stack
    mov rsp, stack_top

    ; Initialize COM1 serial port (OSDev 16550 UART specification)
    call init_serial

    ; Print startup banner over serial
    mov rsi, msg_boot
    call print_serial

    ; Call into Rust kernel main (RDI already holds multiboot info pointer)
    call kmain

    ; EAX holds return status (0 = success, non-zero = error)
    test eax, eax
    jnz .kernel_error

    ; Success: trigger QEMU isa-debug-exit device (I/O port 0xF4)
    ; Port 0xF4 with value 0x10 results in QEMU exit code (0x10 << 1) | 1 = 33
    mov dx, 0xF4
    mov al, 0x10
    out dx, al
    jmp .hang

.kernel_error:
    ; Error: Port 0xF4 with value 0x11 results in QEMU exit code (0x11 << 1) | 1 = 35
    mov dx, 0xF4
    mov al, 0x11
    out dx, al

.hang:
    cli
    hlt
    jmp .hang

; Initialize COM1 UART at 0x3F8 (115200 8N1)
init_serial:
    mov dx, 0x3F9               ; IER: Disable interrupts
    mov al, 0x00
    out dx, al

    mov dx, 0x3FB               ; LCR: Enable DLAB (set baud rate divisor)
    mov al, 0x80
    out dx, al

    mov dx, 0x3F8               ; DLL: Divisor low byte (1 = 115200 baud)
    mov al, 0x01
    out dx, al

    mov dx, 0x3F9               ; DLH: Divisor high byte (0)
    mov al, 0x00
    out dx, al

    mov dx, 0x3FB               ; LCR: 8 bits, no parity, one stop bit (8N1)
    mov al, 0x03
    out dx, al

    mov dx, 0x3FA               ; FCR: Enable FIFO, clear TX/RX, 14-byte threshold
    mov al, 0xC7
    out dx, al

    mov dx, 0x3FC               ; MCR: RTS/DSR set
    mov al, 0x0B
    out dx, al
    ret

; Print null-terminated string at RSI to COM1
print_serial:
.loop:
    lodsb
    test al, al
    jz .done
    mov cl, al

    ; Wait until Transmit Holding Register Empty (bit 5 of LSR 0x3FD)
.wait:
    mov dx, 0x3FD
    in al, dx
    test al, 0x20
    jz .wait

    ; Send byte
    mov dx, 0x3F8
    mov al, cl
    out dx, al
    jmp .loop
.done:
    ret
