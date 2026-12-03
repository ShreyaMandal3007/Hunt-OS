// ============================================================================
// Hunt OS - In-Kernel Driver Parser Fuzzing Suite
// Verifies that no corrupted, truncated, or malformed hardware packet causes:
// - Kernel panic
// - Memory safety violation
// - Infinite hardware wait loops
// ============================================================================

use crate::serial_print;
use super::ps2::fuzz_ps2_parsers;
use super::pci::fuzz_pci_config_parser;
use super::usb::firewall::fuzz_usb_firewall_parser;
use super::storage::ahci::fuzz_ahci_fis_parser;
use super::storage::nvme::fuzz_nvme_cqe_parser;
use super::net::virtio_net::fuzz_virtio_packet_parser;
use super::net::e1000::fuzz_e1000_packet_parser;

pub fn run_all_driver_fuzzers() -> Result<(), &'static str> {
    serial_print("\n[FUZZ] ==================================================\n")?;
    serial_print("[FUZZ]       HUNT OS IN-KERNEL DRIVER PARSER FUZZER      \n")?;
    serial_print("[FUZZ] ==================================================\n")?;

    // 1. Fuzz PS/2 Keyboard and Mouse
    fuzz_ps2_parsers()?;

    // 2. Fuzz PCI Configuration Space & Manifest Validator
    fuzz_pci_config_parser()?;

    // 3. Fuzz USB Firewall Descriptors
    fuzz_usb_firewall_parser()?;

    // 4. Fuzz Storage FIS and CQE Parsers
    fuzz_ahci_fis_parser()?;
    fuzz_nvme_cqe_parser()?;

    // 5. Fuzz Network Packet Parsers
    fuzz_virtio_packet_parser()?;
    fuzz_e1000_packet_parser()?;

    serial_print("[FUZZ] ==================================================\n")?;
    serial_print("[FUZZ]       ALL DRIVER PARSER FUZZING TARGETS PASSED    \n")?;
    serial_print("[FUZZ] ==================================================\n")?;
    Ok(())
}
