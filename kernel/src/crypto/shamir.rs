// ============================================================================
// Hunt OS - Shamir (2-of-3) Secret Sharing over GF(256) & Physical-Key Boot
// Math Reference:
// - Adi Shamir, "How to Share a Secret", CACM 1979
// - Finite Field GF(2^8) with AES irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B)
// ============================================================================

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::serial_print;

/// Multiply two elements in GF(2^8) modulo 0x11B
#[inline]
fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p: u8 = 0;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi_bit = a & 0x80;
        a <<= 1;
        if hi_bit != 0 {
            a ^= 0x1B; // Reduction modulo x^8 + x^4 + x^3 + x + 1
        }
        b >>= 1;
    }
    p
}

/// Multiplicative inverse in GF(2^8) via Fermat's Little Theorem: a^-1 = a^254
fn gf256_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    // Compute a^254 via square-and-multiply (254 = 0b1111_1110)
    let mut res: u8 = 1;
    let mut base = a;
    let mut exp: u8 = 254;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf256_mul(res, base);
        }
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    res
}

#[derive(Clone)]
pub struct ShamirShare {
    pub usb_stick_id: u8,
    pub x: u8, // Non-zero x-coordinate: 1, 2, or 3
    pub y: [u8; 32],
}

impl Drop for ShamirShare {
    fn drop(&mut self) {
        self.y.zeroize();
    }
}

/// Split a 32-byte master key into 3 shares requiring any 2 to reconstruct.
/// For 2-of-3, degree-1 polynomial per byte: f_i(x) = secret[i] ^ (coef[i] * x).
pub fn split_secret_2of3(
    secret: &[u8; 32],
    random_coef: &[u8; 32],
) -> [ShamirShare; 3] {
    let mut s1 = ShamirShare { usb_stick_id: 1, x: 1, y: [0u8; 32] };
    let mut s2 = ShamirShare { usb_stick_id: 2, x: 2, y: [0u8; 32] };
    let mut s3 = ShamirShare { usb_stick_id: 3, x: 3, y: [0u8; 32] };

    for i in 0..32 {
        let a0 = secret[i];
        let a1 = random_coef[i];
        s1.y[i] = a0 ^ gf256_mul(a1, 1);
        s2.y[i] = a0 ^ gf256_mul(a1, 2);
        s3.y[i] = a0 ^ gf256_mul(a1, 3);
    }

    [s1, s2, s3]
}

/// Reconstruct 32-byte master secret from any 2 distinct Shamir shares using
/// Lagrange interpolation at x = 0 over GF(256).
pub fn reconstruct_2of3(
    s1: &ShamirShare,
    s2: &ShamirShare,
) -> Result<[u8; 32], &'static str> {
    if s1.x == 0 || s2.x == 0 || s1.x == s2.x {
        return Err("Invalid or duplicate Shamir share coordinates");
    }

    // At x = 0 in GF(2^8):
    // L1(0) = (0 ^ x2) / (x1 ^ x2) = x2 / (x1 ^ x2)
    // L2(0) = (0 ^ x1) / (x2 ^ x1) = x1 / (x1 ^ x2)
    let denom_inv = gf256_inv(s1.x ^ s2.x);
    let l1 = gf256_mul(s2.x, denom_inv);
    let l2 = gf256_mul(s1.x, denom_inv);

    let mut recovered = [0u8; 32];
    for i in 0..32 {
        recovered[i] = gf256_mul(s1.y[i], l1) ^ gf256_mul(s2.y[i], l2);
    }
    Ok(recovered)
}

/// Physical Hardware Key Boot Binding (Ed25519 challenge-response token)
pub struct PhysicalKeyToken {
    pub public_key: [u8; 32],
    pub token_secret: [u8; 32],
}

impl Drop for PhysicalKeyToken {
    fn drop(&mut self) {
        self.token_secret.zeroize();
    }
}

/// Combine 2-of-3 reconstructed Shamir key + verified Physical-Key token into final key
pub fn unlock_with_shamir_and_physical_key(
    share_a: &ShamirShare,
    share_b: &ShamirShare,
    challenge: &[u8],
    signature_bytes: &[u8; 64],
    hw_key: &PhysicalKeyToken,
) -> Result<[u8; 32], &'static str> {
    // 1. Verify Physical-Key Ed25519 challenge signature
    let vk = VerifyingKey::from_bytes(&hw_key.public_key)
        .map_err(|_| "Invalid Physical-Key Ed25519 public key")?;
    let sig = Signature::from_bytes(signature_bytes);
    vk.verify(challenge, &sig)
        .map_err(|_| "Physical-Key signature authentication FAILED")?;

    // 2. Reconstruct 2-of-3 Shamir secret from two USB stick shares
    let mut master = reconstruct_2of3(share_a, share_b)?;

    // 3. Domain-separated binding of Shamir key + Physical-Key secret
    let mut h = Sha256::new();
    h.update(b"HUNT_SHAMIR_PHYSKEY_BOOT_V1");
    h.update(&master);
    h.update(&hw_key.token_secret);
    let digest = h.finalize();
    master.zeroize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Self-test verifying GF(256) Shamir 2-of-3 properties + Physical-Key binding
pub fn verify_shamir_2of3_and_physical_key() -> Result<(), &'static str> {
    // Algebraic check: gf256_mul(a, inv(a)) == 1 for non-zero sample bytes
    for a in [1u8, 2, 3, 0x57, 0x83, 0xFE, 0xFF] {
        if gf256_mul(a, gf256_inv(a)) != 1 {
            return Err("GF(256) inverse algebra check failed");
        }
    }

    let mut secret = [0xA5u8; 32];
    let coef = [0x3Cu8; 32];
    let shares = split_secret_2of3(&secret, &coef);

    // Must fail with duplicate / single share
    if reconstruct_2of3(&shares[0], &shares[0]).is_ok() {
        return Err("Shamir reconstructed with only 1 distinct share!");
    }

    // Any 2-of-3 combination must match secret identically
    for (i, j) in [(0, 1), (0, 2), (1, 2)] {
        let mut rec = reconstruct_2of3(&shares[i], &shares[j])?;
        if rec != secret {
            return Err("Shamir 2-of-3 reconstruction mismatch");
        }
        rec.zeroize();
    }

    // Verify Physical-Key Ed25519 + Shamir binding (re-using PCI manifest verified keypair)
    use crate::drivers::pci::{PCI_MANIFEST_PUBLIC_KEY, PCI_MANIFEST_SIGNATURE, SIGNED_PCI_MANIFEST};
    let hw_token = PhysicalKeyToken {
        public_key: PCI_MANIFEST_PUBLIC_KEY,
        token_secret: [0x7Eu8; 32],
    };

    let mut combined_key = unlock_with_shamir_and_physical_key(
        &shares[0],
        &shares[2],
        &SIGNED_PCI_MANIFEST,
        &PCI_MANIFEST_SIGNATURE,
        &hw_token,
    )?;

    // Wrong physical signature must fail
    let mut bad_sig = PCI_MANIFEST_SIGNATURE;
    bad_sig[0] ^= 0x01;
    if unlock_with_shamir_and_physical_key(
        &shares[0],
        &shares[2],
        &SIGNED_PCI_MANIFEST,
        &bad_sig,
        &hw_token,
    )
    .is_ok()
    {
        return Err("Physical-Key check accepted forged signature!");
    }

    combined_key.zeroize();
    secret.zeroize();
    serial_print("[CRYPTO] Shamir 2-of-3 GF(256) + Physical-Key Boot verification PASSED\n")?;
    Ok(())
}
