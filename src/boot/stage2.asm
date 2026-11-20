; Hunt OS - Stage 2 Bootloader Stub (Commit 1)
; Loaded by Stage 1 at 0x0000:0x7E00 in Real Mode (16-bit)
;
; References:
;   - QEMU isa-debug-exit device (I/O port 0xF4)
;   - OSDev Wiki: Serial Ports (16550 UART)

bits 16
org 0x7E00

stage2_entry:
    ; Check magic passed from Stage 1 in AX
    cmp ax, 0x4855              ; 'HU'
    jne .invalid_magic

    ; Print Stage 2 greeting
    mov si, msg_s2_entry
    call print_serial_s2

    ; Trigger QEMU isa-debug-exit device on port 0xF4 with code 0x10 (exit status 33)
    mov dx, 0xF4
    mov al, 0x10
    out dx, al

.hang:
    cli
    hlt
    jmp .hang

.invalid_magic:
    mov si, err_s2_magic
    call print_serial_s2
    jmp .hang

print_serial_s2:
    push ax
    push dx
.loop:
    lodsb
    test al, al
    jz .done
    mov ah, al

.wait:
    mov dx, 0x3FD
    in al, dx
    test al, 0x20
    jz .wait

    mov dx, 0x3F8
    mov al, ah
    out dx, al
    jmp .loop
.done:
    pop dx
    pop ax
    ret

msg_s2_entry:  db "[S2] Entered Stage 2 stub successfully", 0x0A, 0
err_s2_magic:  db "[S2] ERR: Invalid Stage 1 handover magic", 0x0A, 0

; Pad to 32 sectors (16 KB = 16384 bytes)
times 16384-($-$$) db 0
