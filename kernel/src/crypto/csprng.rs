// ============================================================================
// Hunt OS - Cryptographically Secure PRNG (CSPRNG)
// Sources:
// 1. Hardware Entropy: x86_64 RDRAND (CPUID.01H:ECX[bit 30], Intel SDM Vol 2B)
// 2. CPU Jitter Entropy: Serialized LFENCE + RDTSC cycle delta sampling
// 3. Conditioning: HKDF-SHA256 (`hkdf` crate, RFC 5869) + BLAKE3 mixing
// 4. Vetted DRBG: `rand_chacha::ChaCha20Rng` (`rand_chacha` crate)
// ============================================================================

use core::arch::asm;
use core::arch::x86_64::__cpuid;
use hkdf::Hkdf;
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use sha2::Sha256;
use zeroize::Zeroize;

use crate::serial_print;

/// Query CPUID.(EAX=01H):ECX[bit 30] for RDRAND support
pub fn cpu_supports_rdrand() -> bool {
    // SAFETY: CPUID leaf 1 is universally valid on x86_64 CPUs (Intel SDM Vol 2A).
    let cpuid = unsafe { __cpuid(1) };
    (cpuid.ecx & (1 << 30)) != 0
}

/// Read serialized 64-bit timestamp counter (`lfence; rdtsc`)
#[inline]
pub fn read_rdtsc_serialized() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: LFENCE serializes instruction stream before RDTSC (Intel SDM Vol 2B).
    // Logged as UNSAFE-0013 in docs/UNSAFE.md.
    unsafe {
        asm!(
            "lfence",
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

/// Sample one 64-bit word from RDRAND with bounded 10-retry loop (Intel SDM Vol 1 §7.3.17.1)
fn sample_rdrand_u64() -> Option<u64> {
    if !cpu_supports_rdrand() {
        return None;
    }
    for _ in 0..10 {
        let mut val: u64;
        let mut ok: u8;
        // SAFETY: CPUID verified RDRAND support above; Carry Flag checks readiness.
        // Logged as UNSAFE-0013 in docs/UNSAFE.md.
        unsafe {
            asm!(
                "rdrand {val}",
                "setc {ok}",
                val = out(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack)
            );
        }
        if ok != 0 {
            return Some(val);
        }
    }
    None
}

/// Collect CPU timing jitter entropy via volatile memory folding & serialized RDTSC deltas
fn collect_jitter_entropy(out: &mut [u8; 32]) {
    let mut hasher = blake3::Hasher::new();
    let mut prev = read_rdtsc_serialized();
    let mut scratch: u64 = 0x9E37_79B9_7F4A_7C15;

    for i in 0..128u64 {
        // Memory-dependent jitter disturbance
        // SAFETY: Volatile stack variable perturbation cannot be optimized out.
        unsafe {
            core::ptr::write_volatile(&mut scratch, scratch.rotate_left(7).wrapping_add(i));
            let v = core::ptr::read_volatile(&scratch);
            hasher.update(&v.to_le_bytes());
        }
        let now = read_rdtsc_serialized();
        let delta = now.wrapping_sub(prev);
        prev = now;
        hasher.update(&delta.to_le_bytes());
        hasher.update(&now.to_le_bytes());
    }

    let digest = hasher.finalize();
    out.copy_from_slice(digest.as_bytes());
}

pub struct HuntCsprng {
    drbg: ChaCha20Rng,
    pub used_rdrand: bool,
}

impl Drop for HuntCsprng {
    fn drop(&mut self) {
        // Re-seed with zero bytes on drop so internal DRBG state doesn't retain secret stream
        let zero_seed = [0u8; 32];
        self.drbg = ChaCha20Rng::from_seed(zero_seed);
    }
}

impl HuntCsprng {
    /// Initialize CSPRNG from RDRAND (if supported) + RDTSC jitter entropy,
    /// conditioned through HKDF-SHA256 into a ChaCha20Rng DRBG.
    pub fn new() -> Result<Self, &'static str> {
        let mut rdrand_pool = [0u8; 32];
        let mut rdrand_present = false;
        for chunk in rdrand_pool.chunks_exact_mut(8) {
            if let Some(word) = sample_rdrand_u64() {
                chunk.copy_from_slice(&word.to_le_bytes());
                rdrand_present = true;
            }
        }

        let mut jitter_pool = [0u8; 32];
        collect_jitter_entropy(&mut jitter_pool);

        // Mix both pools with HKDF-SHA256 (RFC 5869)
        let mut ikm = [0u8; 64];
        ikm[0..32].copy_from_slice(&rdrand_pool);
        ikm[32..64].copy_from_slice(&jitter_pool);

        let hk = Hkdf::<Sha256>::new(Some(b"HUNT_OS_CSPRNG_SALT_V1"), &ikm);
        let mut drbg_seed = [0u8; 32];
        hk.expand(b"HUNT_CHACHA20_DRBG_SEED", &mut drbg_seed)
            .map_err(|_| "HKDF-SHA256 DRBG seed expansion failed")?;

        let drbg = ChaCha20Rng::from_seed(drbg_seed);

        // Zeroize all raw entropy intermediates immediately
        rdrand_pool.zeroize();
        jitter_pool.zeroize();
        ikm.zeroize();
        drbg_seed.zeroize();

        Ok(Self {
            drbg,
            used_rdrand: rdrand_present,
        })
    }

    pub fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.drbg.fill_bytes(dest);
    }

    pub fn next_u64(&mut self) -> u64 {
        self.drbg.next_u64()
    }

    pub fn reseed(&mut self) -> Result<(), &'static str> {
        let mut jitter = [0u8; 32];
        collect_jitter_entropy(&mut jitter);
        let mut current = [0u8; 32];
        self.drbg.fill_bytes(&mut current);

        let mut ikm = [0u8; 64];
        ikm[0..32].copy_from_slice(&current);
        ikm[32..64].copy_from_slice(&jitter);

        let hk = Hkdf::<Sha256>::new(Some(b"HUNT_CSPRNG_RESEED"), &ikm);
        let mut next_seed = [0u8; 32];
        hk.expand(b"HUNT_CHACHA20_DRBG_RESEED", &mut next_seed)
            .map_err(|_| "CSPRNG reseed expand failed")?;

        self.drbg = ChaCha20Rng::from_seed(next_seed);

        jitter.zeroize();
        current.zeroize();
        ikm.zeroize();
        next_seed.zeroize();
        Ok(())
    }
}

pub fn verify_csprng_subsystem() -> Result<(), &'static str> {
    let mut rng = HuntCsprng::new()?;
    let mut sample1 = [0u8; 32];
    let mut sample2 = [0u8; 32];
    rng.fill_bytes(&mut sample1);
    rng.reseed()?;
    rng.fill_bytes(&mut sample2);

    if sample1 == [0u8; 32] || sample2 == [0u8; 32] || sample1 == sample2 {
        return Err("CSPRNG produced degenerate or repeating entropy output");
    }

    if rng.used_rdrand {
        serial_print("[CSPRNG] Seeded from RDRAND + RDTSC Jitter -> HKDF-SHA256 -> ChaCha20Rng DRBG PASSED\n")?;
    } else {
        serial_print("[CSPRNG] RDRAND unavailable on CPUID; seeded from RDTSC Jitter -> HKDF-SHA256 -> ChaCha20Rng DRBG PASSED\n")?;
    }

    sample1.zeroize();
    sample2.zeroize();
    Ok(())
}
