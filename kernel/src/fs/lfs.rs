// ============================================================================
// Hunt OS - Crash-Consistent Log-Structured Filesystem (LFS)
// Crash-Safety Guarantee:
// - Dual alternating superblock/checkpoint sectors (LBA 2 and LBA 3).
// - Append-only log segments starting at LBA 4 (wrap ring up to LBA 127).
// - Every transaction writes the log data + segment header with CRC32 BEFORE
//   updating the older checkpoint sector with `seq + 1` and its own CRC32.
// - If QEMU or power is killed mid-write at ANY byte/sector boundary, mount
//   recovers the highest valid CRC-verified checkpoint cleanly, discarding any
//   uncommitted tail log records.
// ============================================================================

use crate::drivers::storage::ata_pio::AtaSlaveDisk;
use crate::serial_print;

pub const LFS_MAGIC: u32 = 0x4C46_5331; // "LFS1"
pub const LFS_CHECKPOINT_A_LBA: u32 = 2;
pub const LFS_CHECKPOINT_B_LBA: u32 = 3;
pub const LFS_LOG_START_LBA: u32 = 4;
pub const LFS_LOG_END_LBA: u32 = 128; // 124 log sectors = 62 KiB circular log

/// Standard IEEE 802.3 CRC-32 (polynomial 0xEDB88320)
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LfsCheckpoint {
    pub magic: u32,
    pub seq: u64,
    pub active_data_lba: u32,
    pub next_log_lba: u32,
    pub payload_len: u32,
    pub payload_crc32: u32,
    pub header_crc32: u32,
}

impl LfsCheckpoint {
    pub fn serialize(&self) -> [u8; 512] {
        let mut sec = [0u8; 512];
        sec[0..4].copy_from_slice(&self.magic.to_le_bytes());
        sec[4..12].copy_from_slice(&self.seq.to_le_bytes());
        sec[12..16].copy_from_slice(&self.active_data_lba.to_le_bytes());
        sec[16..20].copy_from_slice(&self.next_log_lba.to_le_bytes());
        sec[20..24].copy_from_slice(&self.payload_len.to_le_bytes());
        sec[24..28].copy_from_slice(&self.payload_crc32.to_le_bytes());
        let h_crc = crc32(&sec[0..28]);
        sec[28..32].copy_from_slice(&h_crc.to_le_bytes());
        sec
    }

    pub fn deserialize_and_verify(sec: &[u8; 512]) -> Option<Self> {
        let magic = u32::from_le_bytes([sec[0], sec[1], sec[2], sec[3]]);
        if magic != LFS_MAGIC {
            return None;
        }
        let stored_crc = u32::from_le_bytes([sec[28], sec[29], sec[30], sec[31]]);
        if crc32(&sec[0..28]) != stored_crc {
            return None;
        }
        let seq = u64::from_le_bytes([
            sec[4], sec[5], sec[6], sec[7], sec[8], sec[9], sec[10], sec[11],
        ]);
        let active_data_lba = u32::from_le_bytes([sec[12], sec[13], sec[14], sec[15]]);
        let next_log_lba = u32::from_le_bytes([sec[16], sec[17], sec[18], sec[19]]);
        let payload_len = u32::from_le_bytes([sec[20], sec[21], sec[22], sec[23]]);
        let payload_crc32 = u32::from_le_bytes([sec[24], sec[25], sec[26], sec[27]]);

        if active_data_lba < LFS_LOG_START_LBA
            || active_data_lba >= LFS_LOG_END_LBA
            || next_log_lba < LFS_LOG_START_LBA
            || next_log_lba >= LFS_LOG_END_LBA
            || payload_len > 500
        {
            return None;
        }

        Some(Self {
            magic,
            seq,
            active_data_lba,
            next_log_lba,
            payload_len,
            payload_crc32,
            header_crc32: stored_crc,
        })
    }
}

pub trait BlockBackend {
    fn read_sec(&self, lba: u32, buf: &mut [u8; 512]) -> Result<(), &'static str>;
    fn write_sec(&mut self, lba: u32, buf: &[u8; 512]) -> Result<(), &'static str>;
}

impl BlockBackend for AtaSlaveDisk {
    fn read_sec(&self, lba: u32, buf: &mut [u8; 512]) -> Result<(), &'static str> {
        self.read_sector(lba, buf)
    }
    fn write_sec(&mut self, lba: u32, buf: &[u8; 512]) -> Result<(), &'static str> {
        self.write_sector(lba, buf)
    }
}

pub struct RamBackend {
    pub sectors: [[u8; 512]; 128],
}

impl RamBackend {
    pub const fn new() -> Self {
        Self {
            sectors: [[0u8; 512]; 128],
        }
    }
}

impl BlockBackend for RamBackend {
    fn read_sec(&self, lba: u32, buf: &mut [u8; 512]) -> Result<(), &'static str> {
        let idx = lba as usize;
        if idx >= self.sectors.len() {
            return Err("RamBackend read OOB");
        }
        *buf = self.sectors[idx];
        Ok(())
    }
    fn write_sec(&mut self, lba: u32, buf: &[u8; 512]) -> Result<(), &'static str> {
        let idx = lba as usize;
        if idx >= self.sectors.len() {
            return Err("RamBackend write OOB");
        }
        self.sectors[idx] = *buf;
        Ok(())
    }
}

pub struct LogStructuredFs {
    pub current_cp: LfsCheckpoint,
}

impl LogStructuredFs {
    /// Format a clean initial LFS volume with valid Checkpoint A and initial committed record
    pub fn format(dev: &mut dyn BlockBackend) -> Result<Self, &'static str> {
        let initial_data = b"HUNT_LFS_INIT_SEQ_1";
        let mut data_sec = [0u8; 512];
        data_sec[..initial_data.len()].copy_from_slice(initial_data);
        let p_crc = crc32(&data_sec[..initial_data.len()]);
        dev.write_sec(LFS_LOG_START_LBA, &data_sec)?;

        let cp = LfsCheckpoint {
            magic: LFS_MAGIC,
            seq: 1,
            active_data_lba: LFS_LOG_START_LBA,
            next_log_lba: LFS_LOG_START_LBA + 1,
            payload_len: initial_data.len() as u32,
            payload_crc32: p_crc,
            header_crc32: 0,
        };
        let cp_bytes = cp.serialize();
        dev.write_sec(LFS_CHECKPOINT_A_LBA, &cp_bytes)?;

        let zero_sec = [0u8; 512];
        dev.write_sec(LFS_CHECKPOINT_B_LBA, &zero_sec)?;

        Self::mount_and_recover(dev)
    }

    /// Recover highest CRC-consistent checkpoint and verify its committed data block
    pub fn mount_and_recover(dev: &mut dyn BlockBackend) -> Result<Self, &'static str> {
        let mut sec_a = [0u8; 512];
        let mut sec_b = [0u8; 512];
        dev.read_sec(LFS_CHECKPOINT_A_LBA, &mut sec_a)?;
        dev.read_sec(LFS_CHECKPOINT_B_LBA, &mut sec_b)?;

        let cp_a = LfsCheckpoint::deserialize_and_verify(&sec_a);
        let cp_b = LfsCheckpoint::deserialize_and_verify(&sec_b);

        // Pick valid checkpoint with highest seq, verifying its pointed data block CRC
        let candidates = match (cp_a, cp_b) {
            (Some(a), Some(b)) => {
                if a.seq >= b.seq {
                    [Some(a), Some(b)]
                } else {
                    [Some(b), Some(a)]
                }
            }
            (Some(a), None) => [Some(a), None],
            (None, Some(b)) => [Some(b), None],
            (None, None) => return Err("No valid LFS checkpoint found"),
        };

        for cand in candidates.iter().flatten() {
            let mut data_sec = [0u8; 512];
            if dev.read_sec(cand.active_data_lba, &mut data_sec).is_ok() {
                let len = cand.payload_len as usize;
                if crc32(&data_sec[..len]) == cand.payload_crc32 {
                    return Ok(Self { current_cp: *cand });
                }
            }
        }

        Err("LFS recovery failed: neither checkpoint pointed to consistent data")
    }

    /// Append a transaction atomically to the log and commit to the alternating checkpoint
    pub fn append_transaction(
        &mut self,
        dev: &mut dyn BlockBackend,
        payload: &[u8],
    ) -> Result<u64, &'static str> {
        if payload.len() > 500 {
            return Err("LFS single-block payload too large");
        }

        // Choose next append slot in circular log (leaving active_data_lba untouched!)
        let mut write_lba = self.current_cp.next_log_lba;
        if write_lba >= LFS_LOG_END_LBA || write_lba < LFS_LOG_START_LBA {
            write_lba = LFS_LOG_START_LBA;
        }
        if write_lba == self.current_cp.active_data_lba {
            write_lba += 1;
            if write_lba >= LFS_LOG_END_LBA {
                write_lba = LFS_LOG_START_LBA;
            }
        }

        let mut next_next_lba = write_lba + 1;
        if next_next_lba >= LFS_LOG_END_LBA {
            next_next_lba = LFS_LOG_START_LBA;
        }

        // Step 1: Write log data sector FIRST (old checkpoint still points to previous valid LBA)
        let mut data_sec = [0u8; 512];
        data_sec[..payload.len()].copy_from_slice(payload);
        let p_crc = crc32(&data_sec[..payload.len()]);
        dev.write_sec(write_lba, &data_sec)?;

        // Step 2: Write new checkpoint to the ALTERNATING slot (`seq % 2`)
        let next_seq = self.current_cp.seq.saturating_add(1);
        let next_cp = LfsCheckpoint {
            magic: LFS_MAGIC,
            seq: next_seq,
            active_data_lba: write_lba,
            next_log_lba: next_next_lba,
            payload_len: payload.len() as u32,
            payload_crc32: p_crc,
            header_crc32: 0,
        };
        let cp_lba = if (next_seq & 1) == 1 {
            LFS_CHECKPOINT_A_LBA
        } else {
            LFS_CHECKPOINT_B_LBA
        };
        let cp_bytes = next_cp.serialize();
        dev.write_sec(cp_lba, &cp_bytes)?;

        self.current_cp = next_cp;
        Ok(next_seq)
    }

    pub fn read_committed(&self, dev: &dyn BlockBackend, out: &mut [u8; 512]) -> Result<usize, &'static str> {
        dev.read_sec(self.current_cp.active_data_lba, out)?;
        let len = self.current_cp.payload_len as usize;
        if crc32(&out[..len]) != self.current_cp.payload_crc32 {
            return Err("LFS committed data CRC mismatch");
        }
        Ok(len)
    }
}

/// Self-test verifying in-memory LFS append + simulated torn-write crash consistency
pub fn verify_lfs_consistency() -> Result<(), &'static str> {
    let mut ram = RamBackend::new();
    let mut lfs = LogStructuredFs::format(&mut ram)?;
    let s2 = lfs.append_transaction(&mut ram, b"HUNT_LFS_TX_2")?;
    if s2 != 2 {
        return Err("Unexpected LFS sequence number");
    }

    // Simulate a torn write on Checkpoint A (next seq=3) while Checkpoint B (seq=2) remains valid
    let mut corrupt_cp = [0xAAu8; 512];
    corrupt_cp[0..4].copy_from_slice(&LFS_MAGIC.to_le_bytes()); // Matching magic but bad CRC!
    ram.write_sec(LFS_CHECKPOINT_A_LBA, &corrupt_cp)?;

    let recovered = LogStructuredFs::mount_and_recover(&mut ram)?;
    if recovered.current_cp.seq != 2 {
        return Err("LFS failed to roll back torn checkpoint to seq=2");
    }

    let mut read_buf = [0u8; 512];
    let n = recovered.read_committed(&ram, &mut read_buf)?;
    if &read_buf[..n] != b"HUNT_LFS_TX_2" {
        return Err("LFS recovered data payload mismatch");
    }

    serial_print("[FS-LFS] Log-Structured FS atomic checkpoints & torn-write recovery PASSED\n")?;
    Ok(())
}
