#![no_main]
use hunt_host_audit::{rights, validate_user_slice, CNode, Capability, CapabilityType};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() >= 16 {
        let ptr = u64::from_le_bytes(data[0..8].try_into().unwrap());
        let len = u64::from_le_bytes(data[8..16].try_into().unwrap());
        let ok = validate_user_slice(ptr, len);
        if ok {
            assert!(ptr >= 0x0080_0000 && ptr + len <= 0x00A0_0000);
        }
    }

    let mut cn = CNode::new();
    cn.slots[0] = Capability {
        cap_type: CapabilityType::File,
        rights: rights::READ | rights::WRITE | rights::MINT | rights::REVOKE,
        badge: 7,
        generation: 1,
        object_ptr: 0x2000,
        parent_slot: None,
        is_revoked: false,
    };

    for chunk in data.chunks_exact(5) {
        let op = chunk[0] & 1;
        let s = (chunk[1] as usize) & 63;
        let d = (chunk[2] as usize) & 63;
        let req_rights = chunk[3];
        let badge = chunk[4] as u16;
        if op == 0 {
            let _ = cn.mint(s, d, req_rights, badge);
            // Attenuation invariant holds for all active children
            if cn.slots[d].cap_type != CapabilityType::Null {
                if let Some(p) = cn.slots[d].parent_slot {
                    assert_eq!(cn.slots[d].rights & !cn.slots[p as usize].rights, 0);
                }
            }
        } else {
            let _ = cn.revoke(s);
        }
    }
});
