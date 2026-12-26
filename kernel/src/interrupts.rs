// ============================================================================
// Hunt OS - Central Interrupt & Exception Dispatcher
// References:
// - Intel SDM Vol. 3A Chapter 6: Interrupt and Exception Handling
// - Intel SDM Vol. 3A §6.14.2: 64-Bit Mode Stack Frame
// ============================================================================

use core::sync::atomic::{AtomicU64, Ordering};
use crate::apic;
use crate::serial_print;

extern "C" {
    fn hunt_ring3_fault_resume();
    fn hunt_syscall_stack_top() -> u64;
}

pub static LAST_RING3_FAULT_VEC: AtomicU64 = AtomicU64::new(0);

/// Exact layout of the stack frame passed by isr_common_stub in boot/interrupts.asm
#[repr(C)]
pub struct InterruptFrame {
    // Pushed by isr_common_stub:
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbx: u64,
    pub rbp: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,

    // Pushed by isr_stub_%1:
    pub vector: u64,
    pub error_code: u64,

    // Pushed automatically by CPU (Intel SDM Vol. 3A §6.14.2):
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

pub static TIMER_TICKS: AtomicU64 = AtomicU64::new(0);
pub static BREAKPOINT_COUNT: AtomicU64 = AtomicU64::new(0);

fn print_dec(mut val: u64) {
    if val == 0 {
        let _ = serial_print("0");
        return;
    }
    let mut buf = [0u8; 20];
    let mut idx = 20;
    while val > 0 && idx > 0 {
        idx -= 1;
        buf[idx] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    if let Ok(s) = core::str::from_utf8(&buf[idx..20]) {
        let _ = serial_print(s);
    }
}

/// Central interrupt and exception dispatcher called from NASM stubs
#[no_mangle]
pub extern "C" fn rust_interrupt_dispatcher(frame: &mut InterruptFrame) {
    match frame.vector {
        // Vector 3: Breakpoint Exception (#BP)
        3 => {
            BREAKPOINT_COUNT.fetch_add(1, Ordering::SeqCst);
            let _ = serial_print("[EXCEPTION] #BP Breakpoint caught successfully via IDT\n");
        }

        // Vector 8: Double Fault (#DF) - uses IST1 stack
        8 => {
            let _ = serial_print("[FATAL] #DF Double Fault caught on IST1 stack! Halting.\n");
            loop {
                core::hint::spin_loop();
            }
        }

        // Vector 32: Local APIC Timer
        32 => {
            let ticks = TIMER_TICKS.fetch_add(1, Ordering::SeqCst) + 1;
            apic::eoi();

            if ticks <= 10 {
                let _ = serial_print("[TIMER] APIC Timer Tick ");
                print_dec(ticks);
                let _ = serial_print("/10 received\n");
            }
        }

        // Vector 255: Spurious APIC Interrupt (Intel SDM Vol. 3A §10.9)
        255 => {
            // Do NOT send EOI for spurious interrupt
        }

        // Unhandled Exception or Interrupt
        v => {
            if (frame.cs & 3) == 3 {
                LAST_RING3_FAULT_VEC.store(v, Ordering::SeqCst);
                let _ = serial_print("[FAULT-ISOLATION] Ring 3 fault vec=");
                print_dec(v);
                let _ = serial_print(" trapped & unwound safely\n");
                // SAFETY: Unwinding trapped CPL=3 execution cleanly back to kernel watchdog trampoline. Logged as UNSAFE-0033.
                frame.rax = (-(v as i32) as i64) as u64;
                frame.rip = hunt_ring3_fault_resume as *const () as u64;
                frame.cs = 0x08;
                frame.ss = 0x10;
                frame.rflags = 0x002;
                frame.rsp = unsafe { hunt_syscall_stack_top() };
                return;
            }
            let _ = serial_print("[UNHANDLED] Interrupt vector ");
            print_dec(v);
            let _ = serial_print(" caught! Halting.\n");
            loop {
                core::hint::spin_loop();
            }
        }
    }
}
