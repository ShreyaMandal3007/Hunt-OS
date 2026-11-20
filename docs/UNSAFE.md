# Hunt OS Unsafe Code Register

This file logs and justifies every usage of `unsafe` in Hunt OS according to Rule 7:
> "Every `unsafe` block gets a // SAFETY: comment and an entry in docs/UNSAFE.md."

| ID | File | Function / Block | Justification | Hardware / Architecture Reference |
|---|---|---|---|---|
| UNSAFE-0001 | `kernel/src/main.rs` | `outb` / `inb` serial port I/O | Direct 16550 UART port access (ports 0x3F8, 0x3FD) to output kernel diagnostic messages | Intel SDM Vol 2B, IN/OUT instructions; OSDev 16550 UART |
| UNSAFE-0002 | `kernel/src/main.rs` | `vga_write` / `render_vga_grid` | Direct write to memory-mapped VGA text buffer at physical 0xB8000 | Intel SDM Vol 3A §9.1; OSDev VGA text mode buffer (0xB8000..0xB8FA0) |
| UNSAFE-0003 | `kernel/src/main.rs` | `panic` handler `cli` | Disable interrupts on kernel panic to prevent nested exceptions/NMIs | Intel SDM Vol 2A, CLI instruction |
