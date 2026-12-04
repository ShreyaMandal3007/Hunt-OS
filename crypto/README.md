# Cryptography Subsystem (`/crypto` & `kernel/src/crypto/`)

All cryptographic operations in Hunt OS use audited `no_std` crates (`sha2`, `blake2`, `blake3`, `chacha20poly1305`, `aes-gcm`, `x25519-dalek`, `ed25519-dalek`, `argon2`, `hkdf`, `rand_chacha`, `zeroize`, `subtle`).

See [docs/CRYPTO.md](../docs/CRYPTO.md) for the complete crate & version inventory, CSPRNG/DRBG pipeline, RFC/NIST/Wycheproof vectors, `dudect` checks, RAM-only key pinning (`LockedKey`), and AMD SME / Intel TME support.
