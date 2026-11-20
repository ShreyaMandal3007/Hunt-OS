# Cryptography Subsystem (`/crypto`)

This directory houses audited cryptographic primitives and zeroization glue for Hunt OS.

## Principles & Rules
- Strict Rule 6: No custom crypto implementations. Only audited, established crates (e.g. `sha2`, `ed25519-dalek`, `chacha20poly1305`, `zeroize`).
- Official test vector verification: Every cryptographic algorithm is validated against NIST / RFC test vectors on initialization.
- Constant-time operations and zero-allocation crypto buffers where required.
- Memory zeroization on drop for key material.
