# Hunt OS Unsafe Code Register

This file logs and justifies every usage of `unsafe` in Hunt OS according to Rule 7:
> "Every `unsafe` block gets a // SAFETY: comment and an entry in docs/UNSAFE.md."

| ID | File | Function / Block | Justification | Hardware / Architecture Reference |
|---|---|---|---|---|
| UNSAFE-0001 | `src/lib.rs` | `outb` / `inb` serial port I/O | Direct 16550 UART port access (ports 0x3F8, 0x3FD) to output kernel diagnostic messages | Intel SDM Vol 2B, IN/OUT instructions; OSDev 16550 UART |
