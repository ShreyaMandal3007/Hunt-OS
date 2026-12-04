# Hunt OS Cryptographic Architecture & Audited Crate Inventory

**Status**: Active Specification & Verification Baseline  
**Rule 6 Compliance**: Zero custom cryptographic algorithms. Every primitive is backed by an audited RustCrypto / dalek / rand_chacha `no_std` crate with pinned versions in `Cargo.toml` / `Cargo.lock`, verified at boot and in CI against official RFC, NIST, and Wycheproof test vectors.

---

## 1. Audited Crate & Version Matrix

| Cryptographic Primitive | Standard / Specification | Backing Crate | Pinned Version | Verification Test Vectors |
|---|---|---|---|---|
| **SHA-2 (SHA-256, SHA-512)** | NIST FIPS 180-4 | `sha2` | `0.10.9` | NIST FIPS 180-4 (`""`, `"abc"`) |
| **BLAKE2 (BLAKE2b-512, BLAKE2s-256)** | RFC 7693 | `blake2` | `0.10.6` | RFC 7693 (`"abc"`) |
| **BLAKE3** | BLAKE3 Specification | `blake3` | `1.5.5` (`pure`) | Official BLAKE3 KAT (`"foo"`) |
| **ChaCha20-Poly1305** | RFC 8439 §2.8.2 | `chacha20poly1305` | `0.10.1` | RFC 8439 §2.8.2 + tag forgery rejection |
| **AES-256-GCM** | NIST SP 800-38D | `aes-gcm` / `aes` | `0.10.3` / `0.8.4` | NIST CAVP `gcmEncryptExtIV256.rsp` + Wycheproof tamper rejection |
| **X25519 (ECDH)** | RFC 7748 §6.1 | `x25519-dalek` | `2.0.1` | RFC 7748 Ladder Vectors 1 & 2 |
| **Ed25519 (Signatures)** | RFC 8032 §7.1 | `ed25519-dalek` | `2.2.0` | RFC 8032 Vector 1 + Wycheproof strict malleability rejection (`verify_strict`) |
| **Argon2id (KDF)** | RFC 9106 §5.3 (`v0x13`) | `argon2` | `0.5.3` | RFC 9106 Argon2id v19 (`m=32, t=3, p=4`) |
| **HKDF-SHA256** | RFC 5869 | `hkdf` | `0.12.4` | RFC 5869 Test Case 1 |
| **DRBG (ChaCha20Rng)** | IETF ChaCha20 Stream | `rand_chacha` / `rand_core` | `0.3.1` / `0.6.4` | Deterministic ChaCha20Rng KAT |
| **Constant-Time Primitives** | Constant-Time Masking | `subtle` | `2.6.1` | In-kernel `dudect` Welch's *t*-test (`\|t\| < 4.50`) |
| **Secure Zeroization** | CWE-14 Volatile Scrub | `zeroize` | `1.8.1` | Volatile drop & shutdown scrub checks |

> **Target Backend Note**: Because Hunt OS targets bare-metal `x86_64-hunt.json` with SSE/AVX disabled (`soft-float` / `-mmx,-sse,-avx`), `Makefile` configures `--cfg curve25519_dalek_backend="serial"`, `--cfg poly1305_force_soft`, `--cfg chacha20_force_soft`, `--cfg polyval_force_soft`, and `--cfg aes_force_soft`.

---

## 2. CSPRNG & Entropy Mixing (`kernel/src/crypto/csprng.rs`)
1. **Hardware Entropy (`RDRAND`)**: Queries `CPUID.(EAX=01H):ECX[bit 30]`. When supported, samples 256 bits via `rdrand` with a bounded 10-retry loop checking `CF` readiness (Intel SDM Vol 1 §7.3.17.1).
2. **CPU Jitter Entropy (`LFENCE; RDTSC`)**: Samples 128 serialized timestamp deltas folded over volatile stack perturbations into BLAKE3.
3. **Conditioning & DRBG**: Mixes hardware and jitter pools through `Hkdf::<Sha256>` (`RFC 5869`) into a 256-bit seed initializing `rand_chacha::ChaCha20Rng`. Intermediate entropy buffers are zeroized immediately.

---

## 3. Constant-Time Verification (`kernel/src/crypto/dudect.rs`)
- Executes `dudect`-style interleaved timing measurements (`LFENCE; RDTSC`) comparing secret-class A (full match) against secret-class B (early byte-0 mismatch) over an identical 64-byte aligned buffer (`N = 400`, alternating execution order).
- Crops extreme VM/scheduler outliers and evaluates Welch's *t*-statistic in fixed-point integer arithmetic (`|t| < 4.50`).

---

## 4. RAM-Only Key Pinning & Hardware Memory Encryption
- **RAM-Only / `mlock`-Equivalent Keys (`kernel/src/crypto/locked_keys.rs`)**: Sensitive keys reside inside `LockedKey<N>` / `PINNED_KEY_VAULT` with `is_mlocked: true` (non-pageable, excluded from swap), volatile-zeroized on `Drop` and wiped globally via `zeroize_all_keys_on_shutdown()` on shutdown and kernel panic.
- **AMD SME / Intel TME (`kernel/src/crypto/hw_mem_enc.rs`)**:
  - Checks `"AuthenticAMD"` `CPUID 0x8000_001F:EAX[bit 0]` and sets `MSR_K8_SYSCFG (0xC001_0010)[bit 23]`.
  - Checks `"GenuineIntel"` `CPUID.(EAX=07H, ECX=0):ECX[bit 13]` and verifies/enables `IA32_TME_ACTIVATE (0x982)`.
  - Safely skips hardware MSR writes when QEMU/CPU CPUID reports no SME/TME support.
