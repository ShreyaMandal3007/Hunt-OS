# Userland Subsystem (`/userland`)

This directory houses userland runtimes, libraries, and applications running on Hunt OS.

## Principles
- Capability-confined execution in Ring 3.
- `crt0` startup code and `syscall` stub wrappers.
## Implemented Crates & Format
- `userland/libc_lite`: `no_std` POSIX/C-ABI runtime (`_start`, `write`, `read`, `exit`, `getpid`, `clock_gettime`, `cap_identify`, `hunt_request_sensor`, `malloc`/`free`, `strlen`/`memcpy`/`memset`) over x86_64 `syscall`.
- `userland/hello_app`: Sample Ring 3 application built against `libc_lite` and `userland/user.ld` at virtual `0x00800000`.
- `tools/sign_happ.py` & `kernel/src/app_loader.rs`: Signed `.happ` bundle format (`HAPP` magic + 64B `CapabilityManifest` + RFC 8032 Ed25519 signature); loader enforces signature verification and rejects over-privileged manifests.
