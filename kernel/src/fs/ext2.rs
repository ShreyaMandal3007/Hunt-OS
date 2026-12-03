// ============================================================================
// Hunt OS - Simple Ext2-Style Filesystem
// Layout: Superblock (magic 0xEF53), block bitmap, inode table, direct data blocks.
// Serves as the baseline filesystem before transitioning to the crash-consistent LFS.
// ============================================================================

use crate::serial_print;

pub const EXT2_MAGIC: u16 = 0xEF53;
pub const EXT2_MAX_INODES: usize = 16;
pub const EXT2_MAX_BLOCKS: usize = 32;
pub const EXT2_BLOCK_SIZE: usize = 512;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Ext2Superblock {
    pub magic: u16,
    pub total_inodes: u16,
    pub total_blocks: u16,
    pub free_blocks: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct Ext2Inode {
    pub used: bool,
    pub mode: u16,
    pub size: u32,
    pub direct_block: u16,
    pub name: [u8; 24],
    pub name_len: u8,
}

impl Ext2Inode {
    pub const fn empty() -> Self {
        Self {
            used: false,
            mode: 0,
            size: 0,
            direct_block: 0,
            name: [0u8; 24],
            name_len: 0,
        }
    }
}

pub struct Ext2Volume {
    pub superblock: Ext2Superblock,
    pub block_bitmap: u32,
    pub inodes: [Ext2Inode; EXT2_MAX_INODES],
    pub blocks: [[u8; EXT2_BLOCK_SIZE]; EXT2_MAX_BLOCKS],
}

impl Ext2Volume {
    pub const fn new() -> Self {
        Self {
            superblock: Ext2Superblock {
                magic: EXT2_MAGIC,
                total_inodes: EXT2_MAX_INODES as u16,
                total_blocks: EXT2_MAX_BLOCKS as u16,
                free_blocks: EXT2_MAX_BLOCKS as u16,
            },
            block_bitmap: 0,
            inodes: [Ext2Inode::empty(); EXT2_MAX_INODES],
            blocks: [[0u8; EXT2_BLOCK_SIZE]; EXT2_MAX_BLOCKS],
        }
    }

    fn alloc_block(&mut self) -> Result<u16, &'static str> {
        for idx in 0..EXT2_MAX_BLOCKS {
            if (self.block_bitmap & (1u32 << idx)) == 0 {
                self.block_bitmap |= 1u32 << idx;
                self.superblock.free_blocks = self.superblock.free_blocks.saturating_sub(1);
                return Ok(idx as u16);
            }
        }
        Err("Ext2 out of blocks")
    }

    pub fn create_and_write(&mut self, name: &[u8], data: &[u8]) -> Result<usize, &'static str> {
        if self.superblock.magic != EXT2_MAGIC {
            return Err("Invalid Ext2 superblock magic");
        }
        if name.len() > 24 || data.len() > EXT2_BLOCK_SIZE {
            return Err("Name or file payload exceeds single-block Ext2 limit");
        }
        let inode_idx = self
            .inodes
            .iter()
            .position(|ino| !ino.used)
            .ok_or("Ext2 inode table full")?;

        let blk = self.alloc_block()?;
        self.blocks[blk as usize][..data.len()].copy_from_slice(data);

        let mut ino = Ext2Inode::empty();
        ino.used = true;
        ino.mode = 0o100600;
        ino.size = data.len() as u32;
        ino.direct_block = blk;
        ino.name[..name.len()].copy_from_slice(name);
        ino.name_len = name.len() as u8;
        self.inodes[inode_idx] = ino;

        Ok(inode_idx)
    }

    pub fn read_file(&self, inode_idx: usize, out: &mut [u8]) -> Result<usize, &'static str> {
        if inode_idx >= EXT2_MAX_INODES {
            return Err("Ext2 inode out of bounds");
        }
        let ino = &self.inodes[inode_idx];
        if !ino.used {
            return Err("Ext2 inode not allocated");
        }
        let len = (ino.size as usize).min(out.len()).min(EXT2_BLOCK_SIZE);
        let blk = ino.direct_block as usize;
        if blk >= EXT2_MAX_BLOCKS {
            return Err("Ext2 corrupted block pointer");
        }
        out[..len].copy_from_slice(&self.blocks[blk][..len]);
        Ok(len)
    }
}

pub fn verify_ext2_fs() -> Result<(), &'static str> {
    let mut fs = Ext2Volume::new();
    let ino = fs.create_and_write(b"boot.cfg", b"hunt_ext2_ok")?;
    let mut buf = [0u8; 32];
    let n = fs.read_file(ino, &mut buf)?;
    if &buf[..n] != b"hunt_ext2_ok" {
        return Err("Ext2 readback mismatch");
    }
    serial_print("[FS-EXT2] Ext2 superblock (0xEF53), inode & bitmap read/write PASSED\n")?;
    Ok(())
}
