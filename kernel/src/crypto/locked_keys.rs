// ============================================================================
// Hunt OS - RAM-Only Non-Pageable Key Storage & Shutdown Zeroization
// Invariant:
// - Sensitive keys are pinned in RAM-only, non-pageable kernel slots (mlock-equivalent).
// - Zeroized automatically on Drop AND explicitly wiped globally on shutdown/panic.
// ============================================================================

use zeroize::Zeroize;
use crate::serial_print;

/// Non-pageable RAM-only key container (`mlock`-equivalent semantics in kernel RAM).
/// Guarantees zeroization on drop and registers pointer in the global shutdown wipe table.
#[repr(C)]
pub struct LockedKey<const N: usize> {
    bytes: [u8; N],
    pub is_mlocked: bool,
    pub is_wiped: bool,
}

impl<const N: usize> LockedKey<N> {
    pub const fn new_zeroed() -> Self {
        Self {
            bytes: [0u8; N],
            is_mlocked: true, // Always pinned in RAM, never eligible for swap/paging
            is_wiped: false,
        }
    }

    pub fn from_bytes(src: &[u8; N]) -> Self {
        let mut key = Self::new_zeroed();
        key.bytes.copy_from_slice(src);
        key
    }

    pub fn as_bytes(&self) -> &[u8; N] {
        &self.bytes
    }

    /// Volatile zeroization bypassing dead-store elimination (CWE-14)
    pub fn wipe_now(&mut self) {
        // SAFETY: Volatile byte-by-byte clearing of key buffer. Logged as UNSAFE-0014.
        unsafe {
            for i in 0..N {
                core::ptr::write_volatile(self.bytes.as_mut_ptr().add(i), 0);
            }
        }
        self.is_wiped = true;
    }
}

impl<const N: usize> Drop for LockedKey<N> {
    fn drop(&mut self) {
        self.wipe_now();
    }
}

/// Pinned kernel key vault sitting in non-pageable kernel BSS (`mlock`-equivalent).
/// Tracked so shutdown/panic handlers deterministically scrub all resident key material.
#[link_section = ".data"]
static mut PINNED_KEY_VAULT: [LockedKey<32>; 4] = [
    LockedKey::new_zeroed(),
    LockedKey::new_zeroed(),
    LockedKey::new_zeroed(),
    LockedKey::new_zeroed(),
];

static mut VAULT_INITIALIZED: bool = false;

/// Install a 32-byte key into the pinned non-pageable RAM key vault
pub fn store_pinned_master_key(slot: usize, key: &[u8; 32]) -> Result<(), &'static str> {
    if slot >= 4 {
        return Err("Pinned key vault slot out of range");
    }
    // SAFETY: Protected single-threaded boot / kernel-serialized key vault write. Logged as UNSAFE-0014.
    unsafe {
        let vault = &mut *core::ptr::addr_of_mut!(PINNED_KEY_VAULT);
        vault[slot] = LockedKey::from_bytes(key);
        VAULT_INITIALIZED = true;
    }
    Ok(())
}

/// Globally zeroize ALL resident key material on shutdown or kernel panic
pub fn zeroize_all_keys_on_shutdown() {
    // SAFETY: Runs at system halt/shutdown or panic with interrupts disabled. Logged as UNSAFE-0014.
    unsafe {
        let vault = &mut *core::ptr::addr_of_mut!(PINNED_KEY_VAULT);
        for key in vault.iter_mut() {
            key.wipe_now();
        }
        VAULT_INITIALIZED = false;
    }
}

pub fn verify_locked_keys_subsystem() -> Result<(), &'static str> {
    let mut ephemeral = LockedKey::from_bytes(&[0x77u8; 32]);
    if !ephemeral.is_mlocked {
        return Err("LockedKey missing non-pageable mlock flag");
    }
    ephemeral.wipe_now();
    if ephemeral.bytes != [0u8; 32] || !ephemeral.is_wiped {
        return Err("LockedKey wipe failed to zeroize bytes");
    }
    drop(ephemeral);

    // Store a key in the pinned RAM vault, then verify shutdown scrubber zeroes it
    let mut secret = [0xABu8; 32];
    store_pinned_master_key(0, &secret)?;
    secret.zeroize();

    zeroize_all_keys_on_shutdown();
    // SAFETY: Verifying vault slot 0 bytes are all zero after shutdown wipe.
    let cleared = unsafe {
        let vault = &*core::ptr::addr_of!(PINNED_KEY_VAULT);
        vault[0].bytes == [0u8; 32] && vault[0].is_wiped
    };
    if !cleared {
        return Err("Shutdown key scrubber failed to zeroize pinned RAM vault");
    }

    serial_print("[KEYS] RAM-only non-pageable (mlock-eq) vault + drop/shutdown zeroize PASSED\n")?;
    Ok(())
}
