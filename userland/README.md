# Userland Subsystem (`/userland`)

This directory houses userland runtimes, libraries, and applications running on Hunt OS.

## Principles
- Capability-confined execution in Ring 3.
- `crt0` startup code and `syscall` stub wrappers.
- Capabilities passed as handles or descriptors in registers.
