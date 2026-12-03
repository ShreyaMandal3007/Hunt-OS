// ============================================================================
// Hunt OS - Duress Boot Subsystem (Real / Decoy / Opt-In Panic Key Wipe)
// Policy:
// - Passphrase 1: Unlocks the hidden Real System (Real VFS + operational keys).
// - Passphrase 2: Unlocks the outer Decoy System (benign decoy environment).
// - Passphrase 3 (Key Wipe): OFF BY DEFAULT. Requires explicit `wipe_enabled`
//   AND explicit `wipe_confirmed` before cryptographic key shredding executes.
// ============================================================================

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use super::fde::{
    derive_volume_key_argon2id, FdeVolume, HiddenVolumeStore,
};
use crate::serial_print;

pub const PASSPHRASE_REAL_DEFAULT: &[u8] = b"hunt-real-alpha-2026";
pub const PASSPHRASE_DECOY_DEFAULT: &[u8] = b"hunt-decoy-beta-2026";
pub const PASSPHRASE_WIPE_DEFAULT: &[u8] = b"hunt-wipe-omega-9999";

pub const SALT_REAL: [u8; 16] = *b"HUNT_SALT_REAL_1";
pub const SALT_DECOY: [u8; 16] = *b"HUNT_SALT_DECOY2";
pub const SALT_WIPE: [u8; 16] = *b"HUNT_SALT_WIPE_3";

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum BootMode {
    RealSystem,
    DecoySystem,
    WipeExecuted,
    WipeDeniedDisabled,
    AuthenticationFailed,
}

#[derive(Debug, Clone, Copy)]
pub struct DuressConfig {
    /// Passphrase 3 key-wipe trigger is OFF by default per security spec
    pub wipe_enabled: bool,
    /// Explicit second-step confirmation required to authorize Passphrase 3 wipe
    pub wipe_confirmed: bool,
}

impl DuressConfig {
    pub const fn secure_default() -> Self {
        Self {
            wipe_enabled: false,
            wipe_confirmed: false,
        }
    }
}

pub struct DuressKeySlots {
    pub real_verifier: [u8; 32],
    pub decoy_verifier: [u8; 32],
    pub wipe_verifier: [u8; 32],
    pub volumes: HiddenVolumeStore,
    pub is_wiped: bool,
}

fn verifier_hash(derived_key: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"HUNT_DURESS_VERIFIER_V1");
    h.update(derived_key);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Constant-time 32-byte comparison
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

impl DuressKeySlots {
    pub fn provision_default() -> Result<Self, &'static str> {
        let mut real_key = derive_volume_key_argon2id(PASSPHRASE_REAL_DEFAULT, &SALT_REAL)?;
        let mut decoy_key = derive_volume_key_argon2id(PASSPHRASE_DECOY_DEFAULT, &SALT_DECOY)?;
        let mut wipe_key = derive_volume_key_argon2id(PASSPHRASE_WIPE_DEFAULT, &SALT_WIPE)?;

        let real_verifier = verifier_hash(&real_key);
        let decoy_verifier = verifier_hash(&decoy_key);
        let wipe_verifier = verifier_hash(&wipe_key);

        let volumes = HiddenVolumeStore::initialize_dual_volumes(decoy_key, real_key)?;

        // Verify hidden volume indistinguishability using decoy key
        volumes.verify_hidden_indistinguishability(decoy_key)?;

        real_key.zeroize();
        decoy_key.zeroize();
        wipe_key.zeroize();

        Ok(Self {
            real_verifier,
            decoy_verifier,
            wipe_verifier,
            volumes,
            is_wiped: false,
        })
    }

    /// Cryptographically shred all stored key verifiers and volume slots (volatile write)
    fn shred_all_keys(&mut self) {
        self.real_verifier.zeroize();
        self.decoy_verifier.zeroize();
        self.wipe_verifier.zeroize();
        for sec in self.volumes.decoy_sectors.iter_mut() {
            sec.tag.zeroize();
            sec.ciphertext.zeroize();
        }
        for sec in self.volumes.hidden_sectors.iter_mut() {
            sec.tag.zeroize();
            sec.ciphertext.zeroize();
        }
        self.is_wiped = true;
    }

    /// Evaluate a boot passphrase via Argon2id and determine Real / Decoy / Wipe behavior
    pub fn authenticate_and_boot(
        &mut self,
        passphrase: &[u8],
        policy: &DuressConfig,
    ) -> Result<BootMode, &'static str> {
        if self.is_wiped {
            return Ok(BootMode::AuthenticationFailed);
        }

        // 1. Check Passphrase 1 (Real hidden volume)
        let mut candidate_real = derive_volume_key_argon2id(passphrase, &SALT_REAL)?;
        let v_real = verifier_hash(&candidate_real);
        if ct_eq_32(&v_real, &self.real_verifier) {
            let vol = FdeVolume::new(candidate_real, 1);
            let mut plain = vol.decrypt_sector(&self.volumes.hidden_sectors[0])?;
            candidate_real.zeroize();
            if !plain.starts_with(b"HUNT_REAL_FS") {
                plain.zeroize();
                return Err("Real volume integrity check failed");
            }
            plain.zeroize();
            return Ok(BootMode::RealSystem);
        }
        candidate_real.zeroize();

        // 2. Check Passphrase 2 (Decoy outer volume)
        let mut candidate_decoy = derive_volume_key_argon2id(passphrase, &SALT_DECOY)?;
        let v_decoy = verifier_hash(&candidate_decoy);
        if ct_eq_32(&v_decoy, &self.decoy_verifier) {
            let vol = FdeVolume::new(candidate_decoy, 1);
            let mut plain = vol.decrypt_sector(&self.volumes.decoy_sectors[0])?;
            candidate_decoy.zeroize();
            if !plain.starts_with(b"HUNT_DECOY_FS") {
                plain.zeroize();
                return Err("Decoy volume integrity check failed");
            }
            plain.zeroize();
            return Ok(BootMode::DecoySystem);
        }
        candidate_decoy.zeroize();

        // 3. Check Passphrase 3 (Key Wipe — strictly OFF by default)
        let mut candidate_wipe = derive_volume_key_argon2id(passphrase, &SALT_WIPE)?;
        let v_wipe = verifier_hash(&candidate_wipe);
        candidate_wipe.zeroize();
        if ct_eq_32(&v_wipe, &self.wipe_verifier) {
            if !(policy.wipe_enabled && policy.wipe_confirmed) {
                serial_print("[DURESS] Passphrase 3 detected, but Key Wipe is OFF (disabled by default without explicit enable + confirm)\n")?;
                return Ok(BootMode::WipeDeniedDisabled);
            }
            self.shred_all_keys();
            serial_print("[DURESS] Explicit enable+confirm active: Passphrase 3 executed cryptographic KEY WIPE\n")?;
            return Ok(BootMode::WipeExecuted);
        }

        Ok(BootMode::AuthenticationFailed)
    }
}

/// Verify Duress Boot invariants (Passphrase 1 -> Real, Passphrase 2 -> Decoy, Passphrase 3 -> OFF by default)
pub fn verify_duress_boot_subsystem(override_passphrase: Option<&[u8]>) -> Result<BootMode, &'static str> {
    let mut slots = DuressKeySlots::provision_default()?;
    let default_policy = DuressConfig::secure_default();

    // Verify Passphrase 3 is OFF by default
    if slots.authenticate_and_boot(PASSPHRASE_WIPE_DEFAULT, &default_policy)?
        != BootMode::WipeDeniedDisabled
    {
        return Err("SECURITY BREACH: Passphrase 3 wiped keys while disabled by default!");
    }

    if let Some(pass) = override_passphrase {
        let mode = slots.authenticate_and_boot(pass, &default_policy)?;
        match mode {
            BootMode::RealSystem => {
                serial_print("[DURESS-MILESTONE] Passphrase accepted -> Booted REAL SYSTEM (Hidden Volume Mounted)\n")?;
            }
            BootMode::DecoySystem => {
                serial_print("[DURESS-MILESTONE] Passphrase accepted -> Booted DECOY SYSTEM (Plausible Deniability Volume Mounted)\n")?;
            }
            _ => {
                serial_print("[DURESS-MILESTONE] Boot denied / key wipe disabled\n")?;
            }
        }
        return Ok(mode);
    }

    // Standard full boot check: test Passphrase 1 (Real), Passphrase 2 (Decoy), and explicit Passphrase 3 wipe
    if slots.authenticate_and_boot(PASSPHRASE_REAL_DEFAULT, &default_policy)?
        != BootMode::RealSystem
    {
        return Err("Duress Boot failed: Passphrase 1 did not unlock Real System");
    }
    serial_print("[DURESS] Passphrase 1 verified -> Real System (hidden volume) unlocked\n")?;

    if slots.authenticate_and_boot(PASSPHRASE_DECOY_DEFAULT, &default_policy)?
        != BootMode::DecoySystem
    {
        return Err("Duress Boot failed: Passphrase 2 did not unlock Decoy System");
    }
    serial_print("[DURESS] Passphrase 2 verified -> Decoy System unlocked\n")?;

    // Test explicit enable + confirmation for Passphrase 3
    let armed_policy = DuressConfig {
        wipe_enabled: true,
        wipe_confirmed: true,
    };
    if slots.authenticate_and_boot(PASSPHRASE_WIPE_DEFAULT, &armed_policy)?
        != BootMode::WipeExecuted
    {
        return Err("Duress Boot failed: Confirmed Passphrase 3 did not wipe keys");
    }
    if slots.authenticate_and_boot(PASSPHRASE_REAL_DEFAULT, &armed_policy)?
        != BootMode::AuthenticationFailed
    {
        return Err("SECURITY BREACH: Real key remained usable after Passphrase 3 wipe!");
    }
    serial_print("[DURESS] Passphrase 3 opt-in key wipe verified (Real/Decoy keys permanently destroyed)\n")?;

    Ok(BootMode::RealSystem)
}
