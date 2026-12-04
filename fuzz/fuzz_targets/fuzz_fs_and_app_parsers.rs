#![no_main]
use hunt_host_audit::{parse_ext2_superblock, parse_happ_header_and_policy, validate_ring3_elf_bounds};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_ext2_superblock(data);
    let _ = parse_happ_header_and_policy(data);
    let _ = validate_ring3_elf_bounds(data);
});
