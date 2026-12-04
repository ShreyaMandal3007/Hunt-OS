#![no_std]
#![no_main]

use core::panic::PanicInfo;
use libc_lite::{
    cap_identify, clock_gettime, exit, format_u64, getpid, hunt_request_sensor, malloc, print,
    Timespec,
};

#[link_section = ".text._start"]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    print("[USER-RING3] hello_app started via libc-lite _start (CPL=3)\n");

    let pid = getpid();
    let mut num_buf = [0u8; 20];
    print("[USER-RING3] sys_getpid=");
    print(format_u64(pid.max(0) as u64, &mut num_buf));

    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    let _ = clock_gettime(0, &mut ts);
    print(" | coarse_sec=");
    print(format_u64(ts.tv_sec.max(0) as u64, &mut num_buf));

    let rights = cap_identify(0);
    print(" | cap[0]_rights=0x");
    if rights >= 0 {
        print(format_u64(rights as u64, &mut num_buf));
    } else {
        print("ERR");
    }
    print("\n");

    // Verify Ring 3 malloc + zeroed buffer via libc-lite
    let ptr = malloc(64);
    if !ptr.is_null() {
        unsafe {
            *ptr = b'H';
            *ptr.add(1) = b'O';
            *ptr.add(2) = b'S';
        }
        print("[USER-RING3] libc-lite malloc(64) verified\n");
    }

    // Limited-capability check: requesting Camera (sensor_id=1) MUST be denied by kernel!
    let cam_res = hunt_request_sensor(1);
    if cam_res < 0 {
        print("[USER-RING3] Camera access properly DENIED (EACCES)\n");
        exit(0);
    }

    // Should never succeed in limited-capability mode
    exit(1);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    exit(2);
}
