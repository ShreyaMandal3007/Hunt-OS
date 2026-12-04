// ============================================================================
// Hunt OS - Cryptography Subsystem
// Strict Rule 6: Audited crates only (`sha2`, `ed25519-dalek`, `chacha20poly1305`, `argon2`, `zeroize`).
// Official RFC 8032, RFC 8439, RFC 9106, and NIST FIPS 180-4 test vector verification.
// ============================================================================

pub mod fde;
pub mod shamir;
pub mod duress;
pub mod csprng;
pub mod locked_keys;
pub mod hw_mem_enc;
pub mod dudect;
pub mod tpm;
pub mod vectors;

use ed25519_dalek::{Signature, VerifyingKey, Verifier};
use crate::serial_print;

/// Run complete Hunt OS cryptographic verification suite:
/// - Hardware Memory Encryption (AMD SME / Intel TME)
/// - RAM-only non-pageable keys + shutdown wipe verification
/// - RDRAND + RDTSC Jitter CSPRNG via ChaCha20Rng DRBG
/// - Official RFC / NIST / Wycheproof vectors across all primitives
/// - Dudect-style constant-time timing checks
pub fn run_full_cryptographic_audit() -> Result<(), &'static str> {
    serial_print("\n[CRYPTO-AUDIT] ==================================================\n")?;
    serial_print("[CRYPTO-AUDIT]   HUNT OS AUDITED CRYPTOGRAPHY & SIDE-CHANNEL GATE \n")?;
    serial_print("[CRYPTO-AUDIT] ==================================================\n")?;

    hw_mem_enc::init_hardware_memory_encryption()?;
    locked_keys::verify_locked_keys_subsystem()?;
    csprng::verify_csprng_subsystem()?;
    vectors::run_all_official_crypto_vectors()?;
    dudect::run_dudect_constant_time_checks()?;

    serial_print("[CRYPTO-AUDIT] ==================================================\n")?;
    serial_print("[CRYPTO-AUDIT]   ALL CRYPTO PRIMITIVES, DRBG & DUDECT PASSED     \n")?;
    serial_print("[CRYPTO-AUDIT] ==================================================\n")?;
    Ok(())
}

/// Official RFC 8032 Ed25519 Test Vector 1 (Empty Message)
pub fn verify_rfc8032_ed25519_vectors() -> Result<(), &'static str> {
    let public_key_bytes: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
        0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
        0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
        0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
    ];

    let signature_bytes: [u8; 64] = [
        0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72,
        0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
        0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74,
        0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
        0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac,
        0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
        0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24,
        0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
    ];

    let verifying_key = VerifyingKey::from_bytes(&public_key_bytes)
        .map_err(|_| "Failed to parse RFC 8032 public key")?;
    let signature = Signature::from_bytes(&signature_bytes);

    verifying_key
        .verify(b"", &signature)
        .map_err(|_| "RFC 8032 Ed25519 signature verification failed")?;

    serial_print("[CRYPTO] Official RFC 8032 Ed25519 test vector 1 PASSED\n")?;
    Ok(())
}

/// Verify an Ed25519 signature over arbitrary message bytes using an authorized public key
pub fn verify_ed25519_signature(
    public_key_bytes: &[u8; 32],
    message: &[u8],
    signature_bytes: &[u8; 64],
) -> Result<bool, &'static str> {
    let verifying_key = VerifyingKey::from_bytes(public_key_bytes)
        .map_err(|_| "Invalid Ed25519 public key encoding")?;
    let signature = Signature::from_bytes(signature_bytes);
    Ok(verifying_key.verify(message, &signature).is_ok())
}
