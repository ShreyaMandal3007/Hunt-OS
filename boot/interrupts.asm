; ============================================================================
; Hunt OS - Low-Level Interrupt & Exception Entry Stubs (NASM x86_64)
; References:
; - Intel SDM Vol. 3A Chapter 6: Interrupt and Exception Handling
; - System V AMD64 ABI: Registers saved, pointer to InterruptFrame passed in RDI
; ============================================================================

bits 64
default rel

global isr_stub_table
global isr_common_stub
extern rust_interrupt_dispatcher

section .text

; Macro for exceptions/interrupts WITHOUT CPU error code
%macro ISR_NOERRCODE 1
global isr_stub_%1
isr_stub_%1:
    push qword 0                ; Push dummy error code
    push qword %1               ; Push interrupt vector number
    jmp isr_common_stub
%endmacro

; Macro for exceptions WITH CPU error code (vectors 8, 10, 11, 12, 13, 14, 17, 21)
%macro ISR_ERRCODE 1
global isr_stub_%1
isr_stub_%1:
    ; CPU already pushed error code
    push qword %1               ; Push interrupt vector number
    jmp isr_common_stub
%endmacro

; ----------------------------------------------------------------------------
; Architecture-Defined Exceptions (Vectors 0..31)
; ----------------------------------------------------------------------------
ISR_NOERRCODE 0   ; #DE Divide-by-zero Error
ISR_NOERRCODE 1   ; #DB Debug
ISR_NOERRCODE 2   ; Non-Maskable Interrupt (NMI)
ISR_NOERRCODE 3   ; #BP Breakpoint (INT 3)
ISR_NOERRCODE 4   ; #OF Overflow (INTO)
ISR_NOERRCODE 5   ; #BR Bound Range Exceeded
ISR_NOERRCODE 6   ; #UD Invalid Opcode
ISR_NOERRCODE 7   ; #NM Device Not Available (FPU)
ISR_ERRCODE   8   ; #DF Double Fault (with error code) -> Uses IST1
ISR_NOERRCODE 9   ; Coprocessor Segment Overrun
ISR_ERRCODE   10  ; #TS Invalid TSS
ISR_ERRCODE   11  ; #NP Segment Not Present
ISR_ERRCODE   12  ; #SS Stack-Segment Fault
ISR_ERRCODE   13  ; #GP General Protection Fault
ISR_ERRCODE   14  ; #PF Page Fault (faulting linear address in CR2)
ISR_NOERRCODE 15  ; Reserved
ISR_NOERRCODE 16  ; #MF x87 FPU Floating-Point Error
ISR_ERRCODE   17  ; #AC Alignment Check
ISR_NOERRCODE 18  ; #MC Machine Check
ISR_NOERRCODE 19  ; #XM SIMD Floating-Point Exception
ISR_NOERRCODE 20  ; #VE Virtualization Exception
ISR_ERRCODE   21  ; #CP Control Protection Exception
ISR_NOERRCODE 22  ; Reserved
ISR_NOERRCODE 23  ; Reserved
ISR_NOERRCODE 24  ; Reserved
ISR_NOERRCODE 25  ; Reserved
ISR_NOERRCODE 26  ; Reserved
ISR_NOERRCODE 27  ; Reserved
ISR_NOERRCODE 28  ; Hypervisor Injection Exception
ISR_NOERRCODE 29  ; VMM Communication Exception
ISR_NOERRCODE 30  ; Security Exception
ISR_NOERRCODE 31  ; Reserved

; ----------------------------------------------------------------------------
; Hardware & Software IRQs (Vectors 32..47)
; ----------------------------------------------------------------------------
ISR_NOERRCODE 32  ; Vector 32: Local APIC Timer
ISR_NOERRCODE 33  ; Vector 33: Keyboard (IRQ 1)
ISR_NOERRCODE 34  ; Vector 34: Cascade
ISR_NOERRCODE 35  ; Vector 35: COM2
ISR_NOERRCODE 36  ; Vector 36: COM1
ISR_NOERRCODE 37  ; Vector 37: LPT2
ISR_NOERRCODE 38  ; Vector 38: Floppy
ISR_NOERRCODE 39  ; Vector 39: LPT1 / Spurious IRQ 7
ISR_NOERRCODE 40  ; Vector 40: CMOS RTC
ISR_NOERRCODE 41  ; Vector 41: Free / Peripheral
ISR_NOERRCODE 42  ; Vector 42: Free / Peripheral
ISR_NOERRCODE 43  ; Vector 43: Free / Peripheral
ISR_NOERRCODE 44  ; Vector 44: PS/2 Mouse
ISR_NOERRCODE 45  ; Vector 45: FPU Coprocessor
ISR_NOERRCODE 46  ; Vector 46: Primary ATA
ISR_NOERRCODE 47  ; Vector 47: Secondary ATA

; Spurious APIC Interrupt (Vector 255)
ISR_NOERRCODE 255

; ----------------------------------------------------------------------------
; Common ISR Dispatcher Stub
; ----------------------------------------------------------------------------
isr_common_stub:
    ; Save all 15 general-purpose registers (Intel SDM Vol 3A System V AMD64 ABI)
    push r15
    push r14
    push r13
    push r12
    push r11
    push r10
    push r9
    push r8
    push rdi
    push rsi
    push rbp
    push rbx
    push rdx
    push rcx
    push rax

    ; First argument to rust_interrupt_dispatcher is pointer to InterruptFrame (RDI)
    mov rdi, rsp

    ; System V ABI requires DF (Direction Flag) to be cleared upon function entry
    cld

    ; Call Rust interrupt dispatcher
    call rust_interrupt_dispatcher

    ; Restore all 15 general-purpose registers in reverse order
    pop rax
    pop rcx
    pop rdx
    pop rbx
    pop rbp
    pop rsi
    pop rdi
    pop r8
    pop r9
    pop r10
    pop r11
    pop r12
    pop r13
    pop r14
    pop r15

    ; Pop vector number and error code (pushed by ISR stub)
    add rsp, 16

    ; Return from interrupt: CPU pops RIP, CS, RFLAGS, and (if CPL changed) RSP, SS
    iretq

; ----------------------------------------------------------------------------
; Read-Only Dispatch Table (Function pointers for vectors 0..47, and 255)
; ----------------------------------------------------------------------------
section .rodata
align 8
isr_stub_table:
%assign i 0
%rep 48
    dq isr_stub_%+i
%assign i i+1
%endrep
    ; Vector 255 (index 48 in table)
    dq isr_stub_255
