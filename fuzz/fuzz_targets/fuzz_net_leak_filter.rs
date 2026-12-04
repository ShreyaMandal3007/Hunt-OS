#![no_main]
use hunt_host_audit::inspect_outbound_udp;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let port = u16::from_be_bytes([data[0], data[1]]);
    let payload = &data[2..];
    let allowed = inspect_outbound_udp(port, payload);
    if allowed {
        assert_eq!(port, 51820);
        if payload.len() >= 8 {
            assert_ne!(&payload[4..8], &[0x21, 0x12, 0xA4, 0x42]);
        }
    }
});
