; Hunt OS - Stage 1 MBR Bootloader (fits strictly in 512 bytes)
; Real Mode (16-bit) loaded by BIOS at 0x7C00

bits 16
org 0x7C00

start:
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7C00
    cld

    mov [boot_drive], dl        ; Save boot drive passed in DL

    ; Milestone: Print "Hunt OS" to VGA text mode (0xB800:0x0000)
    mov ax, 0xB800
    mov es, ax
    xor di, di
    mov si, msg_vga
.vga_loop:
    lodsb
    test al, al
    jz .vga_done
    mov ah, 0x0F                ; White on black
    stosw
    jmp .vga_loop
.vga_done:
    xor ax, ax
    mov es, ax                  ; Restore ES to 0

    call init_serial

    mov si, msg_s1
    call print_serial

    ; Check for INT 13h Extensions (AH=41h, BX=55AAh)
    mov ah, 0x41
    mov bx, 0x55AA
    mov dl, [boot_drive]
    int 0x13
    jc .chs_fallback
    cmp bx, 0xAA55
    jne .chs_fallback

    ; Extended Read (AH=42h)
    mov ah, 0x42
    mov dl, [boot_drive]
    mov si, dap
    int 0x13
    jc .disk_error
    jmp .disk_loaded

.chs_fallback:
    mov ah, 0x02
    mov al, 32                  ; 32 sectors (16 KB)
    mov ch, 0                   ; Cylinder 0
    mov cl, 2                   ; Sector 2
    mov dh, 0                   ; Head 0
    mov dl, [boot_drive]
    mov bx, 0x7E00              ; Destination 0x0000:0x7E00
    int 0x13
    jc .disk_error

.disk_loaded:
    ; Enable A20 Gate
    call enable_a20
    jc .a20_error

    mov si, msg_ok
    call print_serial

    ; Jump to Stage 2: DL = drive, AX = 0x4855 ('HU')
    mov dl, [boot_drive]
    mov ax, 0x4855
    jmp 0x0000:0x7E00

.disk_error:
    mov si, err_disk
    call print_serial
    jmp halt_cpu

.a20_error:
    mov si, err_a20
    call print_serial

halt_cpu:
    cli
    hlt
    jmp halt_cpu

; COM1 UART Initialization (0x3F8, 115200 8N1)
init_serial:
    mov dx, 0x3F9
    xor al, al
    out dx, al                  ; IER = 0
    mov dl, 0xFB                ; DX = 0x3FB
    mov al, 0x80
    out dx, al                  ; LCR: DLAB = 1
    mov dl, 0xF8                ; DX = 0x3F8
    mov al, 0x01
    out dx, al                  ; DLL = 1 (115200 baud)
    mov dl, 0xF9
    xor al, al
    out dx, al                  ; DLH = 0
    mov dl, 0xFB
    mov al, 0x03
    out dx, al                  ; LCR: 8N1
    mov dl, 0xFA
    mov al, 0xC7
    out dx, al                  ; FCR: FIFO enable & clear
    mov dl, 0xFC
    mov al, 0x0B
    out dx, al                  ; MCR: RTS/DSR
    ret

; Print null-terminated string at DS:SI to COM1
print_serial:
    push ax
    push cx
    push dx
.loop:
    lodsb
    test al, al
    jz .done
    mov ah, al
    mov cx, 0xFFFF
.wait:
    mov dx, 0x3FD
    in al, dx
    test al, 0x20
    jnz .tx
    dec cx
    jnz .wait
    jmp .loop                   ; Timed out (no COM1 UART on laptop): skip gracefully
.tx:
    mov dl, 0xF8
    mov al, ah
    out dx, al
    jmp .loop
.done:
    pop dx
    pop cx
    pop ax
    ret

; A20 Check & Enable
check_a20:
    pushf
    push ds
    push es
    push di
    push si

    xor ax, ax
    mov ds, ax
    not ax
    mov es, ax

    mov di, 0x7DFE
    mov si, 0x7E0E

    mov al, [ds:di]
    push ax
    mov al, [es:si]
    push ax

    mov byte [ds:di], 0x00
    mov byte [es:si], 0xFF
    cmp byte [ds:di], 0xFF

    pop ax
    mov [es:si], al
    pop ax
    mov [ds:di], al

    pop si
    pop di
    pop es
    pop ds
    popf

    je .disabled
    clc
    ret
.disabled:
    stc
    ret

enable_a20:
    call check_a20
    jnc .done

    ; Fast A20 (Port 0x92)
    in al, 0x92
    or al, 2
    and al, 0xFE
    out 0x92, al
    call check_a20
    jnc .done

    ; Keyboard Controller 8042
    call a20_wait_in
    mov al, 0xAD
    out 0x64, al

    call a20_wait_in
    mov al, 0xD0
    out 0x64, al

    call a20_wait_out
    in al, 0x60
    push ax

    call a20_wait_in
    mov al, 0xD1
    out 0x64, al

    call a20_wait_in
    pop ax
    or al, 2
    out 0x60, al

    call a20_wait_in
    mov al, 0xAE
    out 0x64, al

    call a20_wait_in
    call check_a20
.done:
    ret

a20_wait_in:
    in al, 0x64
    test al, 2
    jnz a20_wait_in
    ret

a20_wait_out:
    in al, 0x64
    test al, 1
    jz a20_wait_out
    ret

boot_drive: db 0

align 4
dap:
    db 0x10                     ; Packet size
    db 0                        ; Reserved
    dw 32                       ; 32 sectors (16 KB)
    dw 0x7E00                   ; Offset
    dw 0x0000                   ; Segment
    dq 1                        ; LBA 1

msg_vga:  db "Hunt OS", 0
msg_s1:   db "Hunt OS", 0x0D, 0x0A, "[S1] Booting...", 0x0A, 0
msg_ok:   db "[S1] Stage 2 loaded, A20 OK", 0x0A, 0
err_disk: db "[S1] ERR: Disk", 0x0A, 0
err_a20:  db "[S1] ERR: A20", 0x0A, 0

times 510-($-$$) db 0
dw 0xAA55
