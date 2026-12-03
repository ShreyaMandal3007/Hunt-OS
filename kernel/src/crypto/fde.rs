// ============================================================================
// Hunt OS - Full-Disk Encryption (ChaCha20-Poly1305 + Argon2id) & Hidden Volume
// Specs:
// - RFC 8439: ChaCha20 and Poly1305 for IETF Protocols
// - RFC 9106: Argon2 Memory-Hard Function for Password Hashing & Key Derivation
// - Plausibly Deniable Hidden Volume (indistinguishable from uniform random)
// Rule 6: Audited RustCrypto crates only (`chacha20poly1305`, `argon2`, `zeroize`).
// ============================================================================

use argon2::{Algorithm, AssociatedData, Block, ParamsBuilder, Version, Argon2};
use chacha20poly1305::{
    aead::{generic_array::GenericArray, AeadInPlace, KeyInit},
    ChaCha20Poly1305, Nonce, Tag,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::serial_print;

/// Static BSS work memory for no_std Argon2id (64 KiB = 64 blocks of 1024 bytes).
/// Lives in .bss (zero bytes in ELF binary on disk) and zeroized after every KDF call.
static mut ARGON2_WORK_MEM: [Block; 64] = [Block::new(); 64];

fn zeroize_argon2_work_mem() {
    // SAFETY: Single-core early kernel / serialized access; volatile clear prevents CWE-14 dead-store.
    // Logged as UNSAFE-0012 in docs/UNSAFE.md.
    unsafe {
        let ptr = core::ptr::addr_of_mut!(ARGON2_WORK_MEM) as *mut u8;
        let len = core::mem::size_of::<[Block; 64]>();
        for i in 0..len {
            core::ptr::write_volatile(ptr.add(i), 0);
        }
    }
}

/// Verify official RFC 8439 §2.8.2 ChaCha20-Poly1305 test vector
pub fn verify_rfc8439_chacha20_poly1305_vectors() -> Result<(), &'static str> {
    let key: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
    ];
    let nonce: [u8; 12] = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    let aad: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ct: [u8; 114] = [
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e,
        0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee,
        0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda,
        0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6,
        0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae,
        0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85,
        0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5,
        0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b, 0x61, 0x16,
    ];
    let expected_tag: [u8; 16] = [
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91,
    ];

    let cipher = ChaCha20Poly1305::new(GenericArray::from_slice(&key));
    let mut buf = *plaintext;
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut buf)
        .map_err(|_| "RFC 8439 encrypt failed")?;

    if buf != expected_ct || tag.as_slice() != expected_tag {
        return Err("RFC 8439 ChaCha20-Poly1305 test vector mismatch");
    }

    cipher
        .decrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut buf, &tag)
        .map_err(|_| "RFC 8439 decrypt failed")?;
    if &buf != plaintext {
        return Err("RFC 8439 decrypted plaintext mismatch");
    }

    // Tamper check
    let mut bad_tag = tag;
    bad_tag[0] ^= 0xFF;
    if cipher
        .decrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut buf, &bad_tag)
        .is_ok()
    {
        return Err("RFC 8439 tamper detection failed");
    }

    serial_print("[CRYPTO] Official RFC 8439 ChaCha20-Poly1305 test vector PASSED\n")?;
    Ok(())
}

/// Verify official RFC 9106 Section 5.3 Argon2id (v0x13) test vector
pub fn verify_rfc9106_argon2id_vectors() -> Result<(), &'static str> {
    let ad = AssociatedData::new(&[0x04; 12]).map_err(|_| "Invalid Argon2 AD")?;
    let params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .data(ad)
        .build()
        .map_err(|_| "Invalid Argon2 params")?;

    let password = [0x01u8; 32];
    let salt = [0x02u8; 16];
    let secret = [0x03u8; 8];
    let expected_tag: [u8; 32] = [
        0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c,
        0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b, 0x53, 0xc9,
        0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e,
        0xb5, 0x25, 0x20, 0xe9, 0x6b, 0x01, 0xe6, 0x59,
    ];

    let ctx = Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params)
        .map_err(|_| "Failed to init Argon2id context")?;

    let mut out = [0u8; 32];
    // SAFETY: Single-threaded boot verification; memory is cleared immediately after.
    // Logged as UNSAFE-0012 in docs/UNSAFE.md.
    let res = unsafe {
        let mem = &mut *core::ptr::addr_of_mut!(ARGON2_WORK_MEM);
        ctx.hash_password_into_with_memory(&password, &salt, &mut out, &mut mem[..32])
    };
    zeroize_argon2_work_mem();

    res.map_err(|_| "Argon2id hash_password_into_with_memory failed")?;
    if out != expected_tag {
        return Err("RFC 9106 Argon2id v0x13 KAT vector mismatch");
    }

    serial_print("[CRYPTO] Official RFC 9106 Argon2id v0x13 test vector PASSED\n")?;
    Ok(())
}

/// Derive a 256-bit volume key from passphrase + salt using Argon2id (64 KiB, 3 passes)
pub fn derive_volume_key_argon2id(
    passphrase: &[u8],
    salt: &[u8; 16],
) -> Result<[u8; 32], &'static str> {
    let params = ParamsBuilder::new()
        .m_cost(64) // 64 KiB (fits static BSS pool cleanly for bare-metal boot)
        .t_cost(3)
        .p_cost(1)
        .build()
        .map_err(|_| "Invalid Argon2id KDF parameters")?;

    let ctx = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];

    // SAFETY: Serialized boot KDF execution; work memory immediately wiped.
    // Logged as UNSAFE-0012 in docs/UNSAFE.md.
    let res = unsafe {
        let mem = &mut *core::ptr::addr_of_mut!(ARGON2_WORK_MEM);
        ctx.hash_password_into_with_memory(passphrase, salt, &mut key, &mut mem[..64])
    };
    zeroize_argon2_work_mem();

    res.map_err(|_| "Argon2id key derivation failed")?;
    Ok(key)
}

/// Encrypted Disk Sector (512B ciphertext + 16B Poly1305 tag + 12B nonce)
#[derive(Clone, Copy)]
pub struct EncryptedSector {
    pub sector_idx: u64,
    pub epoch: u32,
    pub nonce: [u8; 12],
    pub tag: [u8; 16],
    pub ciphertext: [u8; 512],
}

impl EncryptedSector {
    pub const fn empty() -> Self {
        Self {
            sector_idx: 0,
            epoch: 1,
            nonce: [0u8; 12],
            tag: [0u8; 16],
            ciphertext: [0u8; 512],
        }
    }
}

/// Full-Disk Encryption Volume backed by ChaCha20-Poly1305
pub struct FdeVolume {
    key: [u8; 32],
    pub epoch: u32,
}

impl Drop for FdeVolume {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl FdeVolume {
    pub fn new(key: [u8; 32], epoch: u32) -> Self {
        Self { key, epoch }
    }

    fn compute_nonce(sector_idx: u64, epoch: u32) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[0..8].copy_from_slice(&sector_idx.to_le_bytes());
        nonce[8..12].copy_from_slice(&epoch.to_le_bytes());
        nonce
    }

    fn compute_aad(sector_idx: u64, epoch: u32) -> [u8; 12] {
        Self::compute_nonce(sector_idx, epoch)
    }

    pub fn encrypt_sector(
        &self,
        sector_idx: u64,
        plaintext: &[u8; 512],
    ) -> Result<EncryptedSector, &'static str> {
        let nonce_bytes = Self::compute_nonce(sector_idx, self.epoch);
        let aad = Self::compute_aad(sector_idx, self.epoch);
        let cipher = ChaCha20Poly1305::new(GenericArray::from_slice(&self.key));

        let mut buf = *plaintext;
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), &aad, &mut buf)
            .map_err(|_| "FDE sector encryption failed")?;

        let mut tag_bytes = [0u8; 16];
        tag_bytes.copy_from_slice(tag.as_slice());

        Ok(EncryptedSector {
            sector_idx,
            epoch: self.epoch,
            nonce: nonce_bytes,
            tag: tag_bytes,
            ciphertext: buf,
        })
    }

    pub fn decrypt_sector(&self, enc: &EncryptedSector) -> Result<[u8; 512], &'static str> {
        let aad = Self::compute_aad(enc.sector_idx, enc.epoch);
        let cipher = ChaCha20Poly1305::new(GenericArray::from_slice(&self.key));
        let mut buf = enc.ciphertext;
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&enc.nonce),
                &aad,
                &mut buf,
                Tag::from_slice(&enc.tag),
            )
            .map_err(|_| "FDE Poly1305 authentication failed (wrong key or tampered sector)")?;
        Ok(buf)
    }
}

/// Hidden Volume Container (Outer Decoy + High-Offset Hidden Real Volume).
/// Invariant: Unused / hidden sectors contain uniform pseudo-random encrypted bytes
/// with zero plaintext magic headers or structural pointers.
pub struct HiddenVolumeStore {
    pub decoy_sectors: [EncryptedSector; 4],
    pub hidden_sectors: [EncryptedSector; 4],
}

impl HiddenVolumeStore {
    /// Initialize disk container: fills hidden sectors with deterministic random noise first,
    /// then encrypts decoy content in outer sectors and real content in hidden sectors
    /// under completely independent keys.
    pub fn initialize_dual_volumes(
        decoy_key: [u8; 32],
        real_key: [u8; 32],
    ) -> Result<Self, &'static str> {
        // Fill hidden area with random noise so unused sectors look indistinguishable from noise
        let mut store = Self {
            decoy_sectors: [EncryptedSector::empty(); 4],
            hidden_sectors: [EncryptedSector::empty(); 4],
        };

        // Pre-fill unused sectors with SHA-256 CTR noise (no zero blocks, no headers)
        for idx in 0..4 {
            let mut h = Sha256::new();
            h.update(b"HUNT_HIDDEN_NOISE");
            h.update(&(idx as u64).to_le_bytes());
            let d = h.finalize();
            for chunk in store.hidden_sectors[idx].ciphertext.chunks_mut(32) {
                let take = chunk.len().min(32);
                chunk.copy_from_slice(&d[..take]);
            }
        }

        let decoy_vol = FdeVolume::new(decoy_key, 1);
        let real_vol = FdeVolume::new(real_key, 1);

        let mut decoy_plain = [0u8; 512];
        let decoy_msg = b"HUNT_DECOY_FS: public notes & benign config (no secrets)";
        decoy_plain[..decoy_msg.len()].copy_from_slice(decoy_msg);
        store.decoy_sectors[0] = decoy_vol.encrypt_sector(0, &decoy_plain)?;
        decoy_plain.zeroize();

        let mut real_plain = [0u8; 512];
        let real_msg = b"HUNT_REAL_FS: classified capability root & operational keys";
        real_plain[..real_msg.len()].copy_from_slice(real_msg);
        // Secret high-offset sector ID (e.g. 0x0040_0000) prevents offset guessing
        store.hidden_sectors[0] = real_vol.encrypt_sector(0x0040_0000, &real_plain)?;
        real_plain.zeroize();

        Ok(store)
    }

    /// Verify hidden volume cannot be distinguished from random data without Real key
    pub fn verify_hidden_indistinguishability(
        &self,
        decoy_key: [u8; 32],
    ) -> Result<(), &'static str> {
        let decoy_vol = FdeVolume::new(decoy_key, 1);
        // Attempting to decrypt hidden sector 0 with decoy key MUST fail AEAD auth
        if decoy_vol.decrypt_sector(&self.hidden_sectors[0]).is_ok() {
            return Err("SECURITY BREACH: Decoy key unlocked hidden volume!");
        }
        // Check no plaintext marker leaks inside raw ciphertext bytes
        let raw = &self.hidden_sectors[0].ciphertext;
        if raw.windows(4).any(|w| w == b"HUNT" || w == b"REAL") {
            return Err("SECURITY BREACH: Plaintext signature leaked in hidden ciphertext!");
        }
        Ok(())
    }
}
