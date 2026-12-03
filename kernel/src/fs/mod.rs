// ============================================================================
// Hunt OS - Filesystem, Full-Disk Encryption & Duress Boot Orchestrator
// ============================================================================

pub mod canary;
pub mod ephemeral;
pub mod ext2;
pub mod lfs;
pub mod scrub;
pub mod vfs;

use crate::crypto::{duress, shamir};
use crate::drivers::storage::ata_pio::AtaSlaveDisk;
use crate::serial_print;

/// Control sector signatures on Secondary IDE disk (LBA 0) for QEMU integration tests:
/// - `b"HNTCPASS"`: LBA 0 [8..12] = length u32 LE, [12..44] = passphrase bytes
/// - `b"HNTCLFS!"`: Power-cut loop mode (mount/recover LFS -> report -> endless append TX loop)
pub fn init_crypto_and_fs_subsystem() -> Result<(), &'static str> {
    serial_print("\n[FS-CRYPTO] ==================================================\n")?;
    serial_print("[FS-CRYPTO]   FILESYSTEM, FDE, SHAMIR & DURESS BOOT SUITE     \n")?;
    serial_print("[FS-CRYPTO] ==================================================\n")?;

    // 1. Check optional Secondary ATA disk (QEMU `-drive index=1,if=ide,...`) for test harness modes
    let mut disk = AtaSlaveDisk::probe();
    let mut override_passphrase_buf = [0u8; 32];
    let mut override_passphrase_len: Option<usize> = None;

    if disk.present {
        let mut ctrl = [0u8; 512];
        if disk.read_sector(0, &mut ctrl).is_ok() {
            if &ctrl[0..8] == b"HNTCLFS!" {
                serial_print("[LFS-POWERCUT] Secondary ATA disk in LFS Power-Cut Mode\n")?;
                // Mount and verify consistency on recovery!
                let mut lfs = match lfs::LogStructuredFs::mount_and_recover(&mut disk) {
                    Ok(fs) => fs,
                    Err(_) => {
                        serial_print("[LFS-POWERCUT] Formatting fresh LFS volume...\n")?;
                        lfs::LogStructuredFs::format(&mut disk)?
                    }
                };
                let mut verify_buf = [0u8; 512];
                let n = lfs.read_committed(&disk, &mut verify_buf)?;
                if n == 0 {
                    return Err("LFS recovered empty payload");
                }
                serial_print("[LFS-RECOVERY] CONSISTENT LFS RECOVERED CLEANLY seq=")?;
                print_u64(lfs.current_cp.seq);
                serial_print("\n")?;

                // Signal test harness via serial, then write continuous atomic transactions
                // so external script can SIGKILL QEMU mid-write cleanly across 100 iterations!
                let mut tx_payload = [0u8; 32];
                tx_payload[0..14].copy_from_slice(b"HUNT_LFS_DATA_");
                for step in 0u64..10_000 {
                    tx_payload[14..22].copy_from_slice(&step.to_le_bytes());
                    let _ = lfs.append_transaction(&mut disk, &tx_payload)?;
                    if step == 0 {
                        serial_print("[LFS-POWERCUT] WRITING_TRANSACTIONS\n")?;
                    }
                }
                return Ok(());
            } else if &ctrl[0..8] == b"HNTCPASS" {
                let len = u32::from_le_bytes([ctrl[8], ctrl[9], ctrl[10], ctrl[11]]) as usize;
                let clamped = len.min(32);
                override_passphrase_buf[..clamped].copy_from_slice(&ctrl[12..12 + clamped]);
                override_passphrase_len = Some(clamped);
            }
        }
    }

    // 3. Shamir 2-of-3 GF(256) + Physical-Key Boot Verification
    shamir::verify_shamir_2of3_and_physical_key()?;

    // 4. VFS (capability-scoped handles), Canary Files, Metadata Scrubbing, Ephemeral FS, Ext2, LFS
    vfs::verify_vfs_and_canaries()?;
    scrub::verify_metadata_scrubbing()?;
    ephemeral::verify_ephemeral_fs_crypto_erase()?;
    ext2::verify_ext2_fs()?;
    lfs::verify_lfs_consistency()?;

    // 5. Duress Boot & Hidden Volume Verification (Passphrase 1 -> Real, 2 -> Decoy, 3 -> Wipe OFF by default)
    let pass_slice = override_passphrase_len.map(|l| &override_passphrase_buf[..l]);
    duress::verify_duress_boot_subsystem(pass_slice)?;

    serial_print("[FS-CRYPTO] ==================================================\n")?;
    serial_print("[FS-CRYPTO]   ALL CRYPTO, FDE, DURESS & FS CHECKS PASSED      \n")?;
    serial_print("[FS-CRYPTO] ==================================================\n")?;
    Ok(())
}

fn print_u64(mut v: u64) {
    let mut buf = [0u8; 20];
    if v == 0 {
        let _ = serial_print("0");
        return;
    }
    let mut i = 20usize;
    while v > 0 && i > 0 {
        i -= 1;
        buf[i] = b'0' + ((v % 10) as u8);
        v /= 10;
    }
    if let Ok(s) = core::str::from_utf8(&buf[i..]) {
        let _ = serial_print(s);
    }
}
