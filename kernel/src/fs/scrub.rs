// ============================================================================
// Hunt OS - Metadata Scrubbing on Export
// Invariant: Exporting a file clears identifying filesystem timestamps, owner
// UID/PID tags, and strips common embedded container metadata chunks (EXIF/tEXt/Author).
// ============================================================================

use crate::serial_print;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMetadata {
    pub inode_id: u64,
    pub owner_domain_id: u16,
    pub created_ts: u64,
    pub modified_ts: u64,
    pub accessed_ts: u64,
    pub mode: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportedFilePackage {
    pub metadata: FileMetadata,
    pub data_len: usize,
    pub data: [u8; 256],
}

/// Scrub identifying timestamps, owner tags, and embedded EXIF/tEXt/Author chunks
pub fn scrub_metadata_on_export(
    meta: &FileMetadata,
    raw_bytes: &[u8],
) -> Result<ExportedFilePackage, &'static str> {
    let scrubbed_meta = FileMetadata {
        inode_id: 0,
        owner_domain_id: 0,
        created_ts: 0,
        modified_ts: 0,
        accessed_ts: 0,
        mode: 0o644,
    };

    let mut clean_buf = [0u8; 256];
    let mut out_len = 0usize;
    let mut i = 0usize;

    // Strip embedded metadata markers ("EXIF:", "tEXt:", "Author:") cleanly up to newline/null
    while i < raw_bytes.len() && out_len < clean_buf.len() {
        let rest = &raw_bytes[i..];
        if rest.starts_with(b"EXIF:") || rest.starts_with(b"tEXt:") || rest.starts_with(b"Author:") {
            while i < raw_bytes.len() && raw_bytes[i] != b'\n' && raw_bytes[i] != 0 {
                i += 1;
            }
            if i < raw_bytes.len() && (raw_bytes[i] == b'\n' || raw_bytes[i] == 0) {
                i += 1;
            }
            continue;
        }
        clean_buf[out_len] = raw_bytes[i];
        out_len += 1;
        i += 1;
    }

    let _ = meta;
    Ok(ExportedFilePackage {
        metadata: scrubbed_meta,
        data_len: out_len,
        data: clean_buf,
    })
}

pub fn verify_metadata_scrubbing() -> Result<(), &'static str> {
    let dirty_meta = FileMetadata {
        inode_id: 42,
        owner_domain_id: 0x1337,
        created_ts: 1_764_720_000,
        modified_ts: 1_764_720_100,
        accessed_ts: 1_764_720_200,
        mode: 0o600,
    };
    let dirty_payload = b"Author:SecretDev\nEXIF:GPS=37.77,-122.41\nclean_document_body";
    let exported = scrub_metadata_on_export(&dirty_meta, dirty_payload)?;

    if exported.metadata.owner_domain_id != 0
        || exported.metadata.created_ts != 0
        || exported.metadata.modified_ts != 0
        || exported.metadata.accessed_ts != 0
        || exported.metadata.inode_id != 0
    {
        return Err("Metadata timestamps or owner tags survived export scrub");
    }

    let body = &exported.data[..exported.data_len];
    if body != b"clean_document_body" {
        return Err("Metadata chunk scrubber failed to strip identifying headers");
    }

    serial_print("[FS-SCRUB] Export metadata scrubbing (timestamps, owner, EXIF/Author) PASSED\n")?;
    Ok(())
}
