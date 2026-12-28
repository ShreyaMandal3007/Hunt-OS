//! Hunt OS `libc-lite` Runtime for x86_64 Userland (`Ring 3`)
//! Provides POSIX-like C-ABI primitives (`write`, `read`, `exit`, `getpid`,
//! `clock_gettime`, `malloc`/`free`, `strlen`/`memcpy`/`memset`) backed by
//! native `syscall` instructions per `docs/SYSCALLS.md`.

#![no_std]

use core::arch::asm;
use core::cell::UnsafeCell;

pub const SYS_CAP_IDENTIFY: u64 = 0x06;
pub const SYS_TIME: u64 = 0x51;
pub const SYS_WRITE: u64 = 0x5F;
pub const SYS_GETPID: u64 = 0x60;
pub const SYS_EXIT: u64 = 0x61;
pub const SYS_READ: u64 = 0x62;
pub const SYS_SENSOR_OPEN: u64 = 0x63;
pub const SYS_READ_KEY: u64 = 0x67;

pub const FD_STDOUT: u64 = 1;
pub const FD_STDERR: u64 = 2;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[inline(always)]
pub unsafe fn syscall3(id: u64, arg0: u64, arg1: u64, arg2: u64) -> isize {
    let ret: isize;
    // Hunt OS Syscall ABI (docs/SYSCALLS.md): RAX=id, RDI=arg0, RSI=arg1, RDX=arg2
    // CPU clobbers RCX and R11 on `syscall`.
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") id as isize => ret,
            in("rdi") arg0,
            in("rsi") arg1,
            in("rdx") arg2,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }
    ret
}

#[inline(always)]
pub unsafe fn syscall1(id: u64, arg0: u64) -> isize {
    unsafe { syscall3(id, arg0, 0, 0) }
}

/// Write bytes to file descriptor / capability handle (stdout appends to app tile + serial).
#[no_mangle]
pub extern "C" fn write(fd: i32, buf: *const u8, count: usize) -> isize {
    if buf.is_null() || count == 0 {
        return 0;
    }
    unsafe { syscall3(SYS_WRITE, fd as u64, buf as u64, count as u64) }
}

#[no_mangle]
pub extern "C" fn read(fd: i32, buf: *mut u8, count: usize) -> isize {
    if buf.is_null() || count == 0 {
        return 0;
    }
    unsafe { syscall3(SYS_READ, fd as u64, buf as u64, count as u64) }
}

#[no_mangle]
pub extern "C" fn getpid() -> i32 {
    unsafe { syscall1(SYS_GETPID, 0) as i32 }
}

#[no_mangle]
pub extern "C" fn clock_gettime(_clk_id: i32, tp: *mut Timespec) -> i32 {
    if tp.is_null() {
        return -1;
    }
    let coarse_ms = unsafe { syscall1(SYS_TIME, 0) };
    if coarse_ms < 0 {
        return -1;
    }
    let secs = (coarse_ms as i64) / 1000;
    let nsec = ((coarse_ms as i64) % 1000) * 1_000_000;
    unsafe {
        (*tp).tv_sec = secs;
        (*tp).tv_nsec = nsec;
    }
    0
}

#[no_mangle]
pub extern "C" fn cap_identify(slot: u64) -> isize {
    unsafe { syscall1(SYS_CAP_IDENTIFY, slot) }
}

#[no_mangle]
pub extern "C" fn hunt_request_sensor(sensor_id: u64) -> isize {
    unsafe { syscall1(SYS_SENSOR_OPEN, sensor_id) }
}

/// Read kernel-delivered keystrokes directly when caller PID holds keyboard focus.
/// Kernel rejects unfocused callers (`-13 EACCES`) and overlays (`-1 EPERM`).
#[no_mangle]
pub extern "C" fn hunt_read_key(buf: *mut u8, count: usize) -> isize {
    if buf.is_null() || count == 0 {
        return -22;
    }
    unsafe { syscall3(SYS_READ_KEY, buf as u64, count as u64, 0) }
}

#[no_mangle]
pub extern "C" fn exit(status: i32) -> ! {
    unsafe {
        let _ = syscall1(SYS_EXIT, status as u64);
    }
    loop {
        core::hint::spin_loop();
    }
}

pub fn print(s: &str) -> isize {
    let bytes = s.as_bytes();
    write(FD_STDOUT as i32, bytes.as_ptr(), bytes.len())
}

// ----------------------------------------------------------------------------
// Minimal Userland Bump + Block Allocator (64 KiB isolated arena in .bss)
// ----------------------------------------------------------------------------

const ARENA_SIZE: usize = 65536;

struct Arena {
    buf: UnsafeCell<[u8; ARENA_SIZE]>,
    offset: UnsafeCell<usize>,
}

unsafe impl Sync for Arena {}

static USER_ARENA: Arena = Arena {
    buf: UnsafeCell::new([0u8; ARENA_SIZE]),
    offset: UnsafeCell::new(0),
};

#[no_mangle]
pub extern "C" fn malloc(size: usize) -> *mut u8 {
    if size == 0 {
        return core::ptr::null_mut();
    }
    let aligned = (size + 15) & !15;
    unsafe {
        let off_ptr = USER_ARENA.offset.get();
        let cur = *off_ptr;
        let next = match cur.checked_add(aligned) {
            Some(n) if n <= ARENA_SIZE => n,
            _ => return core::ptr::null_mut(),
        };
        *off_ptr = next;
        (*USER_ARENA.buf.get()).as_mut_ptr().add(cur)
    }
}

#[no_mangle]
pub extern "C" fn free(_ptr: *mut u8) {
    // Bump arena frees on process teardown / cryptographic zeroize
}

#[no_mangle]
pub unsafe extern "C" fn memset(s: *mut u8, c: i32, n: usize) -> *mut u8 {
    let mut i = 0;
    while i < n {
        unsafe { *s.add(i) = c as u8 };
        i += 1;
    }
    s
}

#[no_mangle]
pub unsafe extern "C" fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    let mut i = 0;
    while i < n {
        unsafe { *dst.add(i) = *src.add(i) };
        i += 1;
    }
    dst
}

#[no_mangle]
pub extern "C" fn strlen(s: *const u8) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut len = 0usize;
    unsafe {
        while *s.add(len) != 0 {
            len += 1;
        }
    }
    len
}

pub fn format_u64(mut v: u64, out: &mut [u8; 20]) -> &str {
    if v == 0 {
        out[19] = b'0';
        return core::str::from_utf8(&out[19..20]).unwrap_or("0");
    }
    let mut pos = 20;
    while v > 0 && pos > 0 {
        pos -= 1;
        out[pos] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    core::str::from_utf8(&out[pos..20]).unwrap_or("")
}
