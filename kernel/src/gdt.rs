// ============================================================================
// Hunt OS - Global Descriptor Table (GDT), Task State Segment (TSS), & IST
// References:
// - Intel SDM Vol. 3A §7.7: Task Management in 64-Bit Mode
// - Intel SDM Vol. 3A §8.2.3: TSS Descriptor in 64-Bit Mode
// - Intel SDM Vol. 3A §6.14.5: Interrupt Stack Table (IST)
// ============================================================================

use core::arch::asm;

/// Minimum 64-bit TSS size per Intel SDM Vol. 3A §7.7 Table 7-2 is 104 bytes.
#[repr(C, packed)]
pub struct Tss {
    reserved0: u32,
    pub rsp0: u64,
    pub rsp1: u64,
    pub rsp2: u64,
    reserved1: u64,
    pub ist1: u64,
    pub ist2: u64,
    pub ist3: u64,
    pub ist4: u64,
    pub ist5: u64,
    pub ist6: u64,
    pub ist7: u64,
    reserved2: u64,
    reserved3: u16,
    pub iomap_base: u16,
}

/// GDT Pointer for lgdt instruction (Intel SDM Vol. 3A §3.5.1)
#[repr(C, packed)]
pub struct Gdtr {
    limit: u16,
    base: u64,
}

/// Dedicated 16-byte aligned stacks for IST and kernel execution
const STACK_SIZE: usize = 4096;

#[repr(align(16))]
struct Stack([u8; STACK_SIZE]);

static mut DOUBLE_FAULT_STACK: Stack = Stack([0u8; STACK_SIZE]);
static mut NMI_STACK: Stack = Stack([0u8; STACK_SIZE]);
static mut KERNEL_RSP0_STACK: Stack = Stack([0u8; STACK_SIZE]);

/// Static TSS instance
static mut KERNEL_TSS: Tss = Tss {
    reserved0: 0,
    rsp0: 0,
    rsp1: 0,
    rsp2: 0,
    reserved1: 0,
    ist1: 0,
    ist2: 0,
    ist3: 0,
    ist4: 0,
    ist5: 0,
    ist6: 0,
    ist7: 0,
    reserved2: 0,
    reserved3: 0,
    iomap_base: 104, // 104 = size of TSS; no I/O permission bitmap
};

/// 64-bit GDT:
/// - 0x00: Null descriptor
/// - 0x08: Kernel Code 64-bit (DPL 0)
/// - 0x10: Kernel Data 64-bit (DPL 0)
/// - 0x18: User Data 64-bit (DPL 3)
/// - 0x20: User Code 64-bit (DPL 3)
/// - 0x28: TSS Descriptor (16 bytes = 2 slots: indices 5 and 6)
#[repr(align(8))]
struct GdtTable([u64; 7]);

static mut GDT: GdtTable = GdtTable([
    0x0000000000000000, // 0x00: Null
    0x00209A0000000000, // 0x08: Kernel Code (Present, DPL 0, Code, Readable, 64-bit Long Mode)
    0x0000920000000000, // 0x10: Kernel Data (Present, DPL 0, Data, Writable)
    0x0000F20000000000, // 0x18: User Data (Present, DPL 3, Data, Writable)
    0x0020FA0000000000, // 0x20: User Code (Present, DPL 3, Code, Readable, 64-bit Long Mode)
    0x0000000000000000, // 0x28: TSS low 64 bits (populated dynamically)
    0x0000000000000000, // 0x30: TSS high 64 bits (populated dynamically)
]);

pub const KERNEL_CODE_SELECTOR: u16 = 0x08;
pub const KERNEL_DATA_SELECTOR: u16 = 0x10;
pub const USER_DATA_SELECTOR: u16 = 0x18 | 3;
pub const USER_CODE_SELECTOR: u16 = 0x20 | 3;
pub const TSS_SELECTOR: u16 = 0x28;

/// Initialize GDT, populate TSS with IST stacks, and load Task Register via `ltr`
pub fn init_gdt_and_tss() -> Result<(), &'static str> {
    // SAFETY: Initializing kernel GDT and TSS during single-threaded boot.
    // Stacks are 16-byte aligned per System V AMD64 ABI.
    // Logged in docs/UNSAFE.md.
    unsafe {
        // 1. Configure TSS stacks (top of stack = base + STACK_SIZE)
        let rsp0_top = core::ptr::addr_of!(KERNEL_RSP0_STACK.0).cast::<u8>().add(STACK_SIZE) as u64;
        let df_top = core::ptr::addr_of!(DOUBLE_FAULT_STACK.0).cast::<u8>().add(STACK_SIZE) as u64;
        let nmi_top = core::ptr::addr_of!(NMI_STACK.0).cast::<u8>().add(STACK_SIZE) as u64;

        KERNEL_TSS.rsp0 = rsp0_top;
        KERNEL_TSS.ist1 = df_top;  // IST1 = Double Fault (#DF) stack
        KERNEL_TSS.ist2 = nmi_top; // IST2 = NMI stack

        // 2. Build 16-byte TSS descriptor in GDT slots 5 and 6
        // Intel SDM Vol. 3A §8.2.3: System Segment Descriptors in 64-bit Mode
        let tss_base = core::ptr::addr_of!(KERNEL_TSS) as u64;
        let tss_limit = (core::mem::size_of::<Tss>() - 1) as u64;

        let limit_low = tss_limit & 0xFFFF;
        let base_low = tss_base & 0xFFFF;
        let base_mid = (tss_base >> 16) & 0xFF;
        let type_attr = 0x89u64; // Present (bit 7), DPL 0 (bits 6:5), Available 64-bit TSS (0x9)
        let limit_high_flags = (tss_limit >> 16) & 0x0F;
        let base_high_mid = (tss_base >> 24) & 0xFF;
        let base_high = tss_base >> 32;

        let tss_desc_low = limit_low
            | (base_low << 16)
            | (base_mid << 32)
            | (type_attr << 40)
            | (limit_high_flags << 48)
            | (base_high_mid << 56);

        let tss_desc_high = base_high;

        GDT.0[5] = tss_desc_low;
        GDT.0[6] = tss_desc_high;

        // 3. Load GDT via lgdt
        let gdtr = Gdtr {
            limit: (core::mem::size_of::<GdtTable>() - 1) as u16,
            base: core::ptr::addr_of!(GDT.0).cast::<u64>() as u64,
        };

        asm!("lgdt [{}]", in(reg) &raw const gdtr, options(readonly, nostack, preserves_flags));

        // 4. Reload segment registers
        asm!(
            "mov ds, {0:x}",
            "mov es, {0:x}",
            "mov fs, {0:x}",
            "mov gs, {0:x}",
            "mov ss, {0:x}",
            in(reg) KERNEL_DATA_SELECTOR,
            options(nostack, preserves_flags)
        );

        // 5. Load Task Register (TR) with TSS selector
        asm!("ltr {0:x}", in(reg) TSS_SELECTOR, options(nostack, preserves_flags));
    }

    // Verify TR was loaded correctly via str instruction
    let tr = read_tr();
    if tr != TSS_SELECTOR {
        return Err("Task Register (TR) does not match TSS selector");
    }

    Ok(())
}

/// Read current Task Register selector using STR instruction
pub fn read_tr() -> u16 {
    let tr: u16;
    // SAFETY: Reading architectural Task Register.
    unsafe {
        asm!("str {0:x}", out(reg) tr, options(nomem, nostack, preserves_flags));
    }
    tr
}
