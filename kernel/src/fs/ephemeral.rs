// ============================================================================
// Hunt OS - Ephemeral Per-Process Filesystem with Cryptographic Erase
// Invariant: Each process workspace uses a dedicated ChaCha20-Poly1305 ephemeral
// key. Upon process teardown, `cryptographic_erase()` volatile-zeroizes the key,
// rendering all encrypted workspace files permanently unrecoverable.
// ============================================================================

use chacha20poly1305::{
    aead::{generic_array::GenericArray, AeadInPlace, KeyInit},
    ChaCha20Poly1305, Nonce, Tag,
};
use zeroize::Zeroize;

use crate::serial_print;

pub struct EphemeralProcessFs {
    pub process_id: u16,
    ephemeral_key: [u8; 32],
    nonce: [u8; 12],
    tag: [u8; 16],
    ciphertext: [u8; 128],
    data_len: usize,
    pub erased: bool,
}

impl Drop for EphemeralProcessFs {
    fn drop(&mut self) {
        self.ephemeral_key.zeroize();
    }
}

impl EphemeralProcessFs {
    pub fn create(process_id: u16, session_key: [u8; 32]) -> Self {
        let mut nonce = [0u8; 12];
        nonce[0..2].copy_from_slice(&process_id.to_le_bytes());
        Self {
            process_id,
            ephemeral_key: session_key,
            nonce,
            tag: [0u8; 16],
            ciphertext: [0u8; 128],
            data_len: 0,
            erased: false,
        }
    }

    pub fn write_temp(&mut self, plaintext: &[u8]) -> Result<(), &'static str> {
        if self.erased {
            return Err("Ephemeral FS already cryptographically erased");
        }
        if plaintext.len() > self.ciphertext.len() {
            return Err("Ephemeral FS temp buffer exceeded");
        }
        self.ciphertext[..plaintext.len()].copy_from_slice(plaintext);
        self.data_len = plaintext.len();

        let cipher = ChaCha20Poly1305::new(GenericArray::from_slice(&self.ephemeral_key));
        let tag = cipher
            .encrypt_in_place_detached(
                Nonce::from_slice(&self.nonce),
                &self.process_id.to_le_bytes(),
                &mut self.ciphertext[..self.data_len],
            )
            .map_err(|_| "Ephemeral FS encryption failed")?;
        self.tag.copy_from_slice(tag.as_slice());
        Ok(())
    }

    pub fn read_temp(&self, out: &mut [u8]) -> Result<usize, &'static str> {
        if self.erased {
            return Err("Ephemeral FS erased: key destroyed");
        }
        if out.len() < self.data_len {
            return Err("Output buffer too small");
        }
        out[..self.data_len].copy_from_slice(&self.ciphertext[..self.data_len]);
        let cipher = ChaCha20Poly1305::new(GenericArray::from_slice(&self.ephemeral_key));
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&self.nonce),
                &self.process_id.to_le_bytes(),
                &mut out[..self.data_len],
                Tag::from_slice(&self.tag),
            )
            .map_err(|_| "Ephemeral FS decryption failed")?;
        Ok(self.data_len)
    }

    /// Destroy ephemeral encryption key via volatile zeroize, rendering ciphertext unrecoverable
    pub fn cryptographic_erase(&mut self) {
        self.ephemeral_key.zeroize();
        self.erased = true;
    }
}

pub fn verify_ephemeral_fs_crypto_erase() -> Result<(), &'static str> {
    let key = [0x42u8; 32];
    let mut eph = EphemeralProcessFs::create(7, key);
    eph.write_temp(b"ephemeral_session_token=secret_12345")?;

    let mut buf = [0u8; 64];
    let n = eph.read_temp(&mut buf)?;
    if &buf[..n] != b"ephemeral_session_token=secret_12345" {
        return Err("Ephemeral FS readback mismatch");
    }

    eph.cryptographic_erase();

    // Reading after cryptographic erase MUST fail
    if eph.read_temp(&mut buf).is_ok() {
        return Err("SECURITY BREACH: Ephemeral FS readable after cryptographic erase!");
    }
    // Verify key bytes are zeroized
    if eph.ephemeral_key != [0u8; 32] {
        return Err("SECURITY BREACH: Ephemeral key not zeroized!");
    }

    serial_print("[FS-EPHEMERAL] Per-process ephemeral FS + cryptographic erase PASSED\n")?;
    Ok(())
}
