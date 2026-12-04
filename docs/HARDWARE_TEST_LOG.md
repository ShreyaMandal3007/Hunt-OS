# Hunt OS — Manual Hardware & Hypervisor Test Log

> **Environment Scope & Honest Status**: This repository was built and verified inside a Linux host with a `13th Gen Intel(R) Core(TM) i7-13620H` CPU, `/dev/kvm`, and `qemu-system-x86_64`. Separate physical machines (Intel desktop, AMD system, bare-metal laptop) and proprietary/GUI hypervisor installations (`VirtualBox`, `VMware Workstation/Fusion`) are not attached to the CI sandbox and require manual execution on your target devices using this matrix and image set.

---

## 1. Automated Pre-Flight Hardware & Hypervisor Matrix (`just test-hw-matrix`)

Executed locally via `tests/test_hw_matrix.sh` on this host (`13th Gen Intel(R) Core(TM) i7-13620H`):

| Profile Tested | Execution Mode | Result | Recorded Issues / Mitigations |
| :--- | :--- | :--- | :--- |
| Host Silicon (`-enable-kvm -cpu host`) | Real host Intel KVM | **PASS (`rc=33`)** | Native execution on host `i7-13620H` silicon completed full boot & all kernel suites cleanly. |
| Intel Skylake (`-cpu Skylake-Client`) | QEMU TCG | **PASS (`rc=33`)** | Full suite passed cleanly. |
| AMD EPYC (`-cpu EPYC`) | QEMU TCG | **PASS (`rc=33`)** | Full suite passed cleanly; SME (`hw_mem_enc`) safely skipped when CPUID bit absent. |
| Modern Laptop Chipset (`-M q35 -device qemu-xhci`) | QEMU TCG | **PASS (`rc=33`)** | **Recorded Finding:** Q35 MCH (`0x8086:0x29C0`), ICH9 LPC, and AHCI controllers are quarantined as unrecognized by the QEMU-440FX Ed25519 `SIGNED_PCI_MANIFEST`; Q35 lacks default `0x100E` e1000 so hardware wire TX skips safely. |
| VMware SVGA-II (`-vga vmware`) | QEMU TCG | **PASS (`rc=33`)** | **Recorded Finding:** VMware SVGA-II (`0x15AD:0x0405`) is quarantined by `SIGNED_PCI_MANIFEST`; kernel falls back cleanly to 80×25 VGA text mode (`0xB8000`) instead of 1024×768 Bochs LFB. |
| El Torito ISO (`-cdrom target/hunt_base_no_tor.iso -boot d`) | QEMU SeaBIOS | **PASS (`rc=33`)** | **Caught & Fixed Failure:** Initially failed in Stage 2 (`[S2] INT13 AH/DL=01 80`) because El Torito HDD emulation rejects `INT 13h AH=42h` when `AH=41h` is unsupported. Fixed in `boot/stage2.asm` with `AH=08h`/`AH=02h` CHS fallback; ISO now boots identically (`rc=33`). |
| Serial-less Laptop (`-serial none`) | QEMU TCG | **PASS (`rc=33`)** | **Fixed Preemptively:** Bounded `0x3FD` UART polling (`0xFFFF` loop) added to `boot/stage1.asm` & `boot/stage2.asm` plus `COM1_OFFLINE` fallback in `kernel/src/main.rs` so missing Super I/O UARTs never hang or abort boot. |

---

## 2. Known Bare-Metal & Hypervisor Gaps Found During Audit

1. **Ed25519 Signed PCI Whitelist Scope (`kernel/src/drivers/pci.rs`)**:
   - `SIGNED_PCI_MANIFEST` currently authorizes 8 QEMU PIIX/440FX devices (`0x8086:0x1237`, `0x7000`, `0x7010`, `0x7113`, `0x1234:0x1111`, `0x8086:0x100E`, `0x1AF4:0x1000`, `0x1B36:0x000D`).
   - On bare-metal Intel/AMD machines, laptops, VirtualBox (`0x80EE:0xBEEF` VBoxVGA), and VMware (`0x15AD:0x0405` SVGA-II / `vmxnet3`), host controllers will trigger `[PCI-AUDIT] WARNING: Unrecognized PCI Device quarantined [BLOCKED]` until that target's PCI IDs are enrolled and re-signed in `pci.rs`.
2. **Legacy BIOS / CSM vs Pure UEFI Class-3 Boot (`kernel/src/uefi_main.rs`)**:
   - The full kernel image (`target/disk.img` and `target/hunt_base_no_tor.iso`) currently boots via Legacy BIOS / UEFI CSM (`stage1.asm` -> `stage2.asm`).
   - The UEFI binary (`target/uefi_esp.img`, `uefi_main.rs`) validates UEFI entry cleanly under OVMF but is a minimal boot stub (`BOOTX64.EFI`) rather than a full UEFI GOP handoff loader for `hunt_kernel_elf`. Pure UEFI-only laptops with CSM disabled will run the UEFI stub unless CSM is enabled in firmware.
3. **Storage & Display Constraints on Bare Metal**:
   - NVMe/AHCI/USB-xHCI drivers currently use capability/MMIO bring-up skeletons + simulated hardware probe loops where real board firmware differs (no full ACPI AML parser yet; Stage 2 `BootInfo.acpi_rsdp` is `0`).
   - High-res LFB compositor expects Bochs VBE (`0x1234:0x1111`); other GPUs fall back cleanly to VGA text mode (`0xB8000`) when BIOS text mode is active.

---

## 3. Manual Boot Media Preparation Commands

Build clean boot artifacts first:
```bash
just build
make iso
make uefi
```

- **USB Flash Drive (Real Intel / AMD / Laptop — Legacy/CSM Enabled):**
  > Replace `/dev/sdX` carefully with your USB device (`lsblk`), never a partition like `/dev/sdX1`.
  ```bash
  sudo dd if=target/disk.img of=/dev/sdX bs=4M status=progress conv=fsync
  ```
- **VirtualBox (Version 7.x):**
  - Boot optical image directly: attach `target/hunt_base_no_tor.iso` to IDE Primary Master CD/DVD, Enable PAE/NX, Chipset `PIIX3`, Graphics `VBoxVGA`, Network `Intel PRO/1000 MT Desktop (82540EM)`, Serial Port COM1 -> Raw File (optional).
  - Or convert raw disk to VDI:
    ```bash
    VBoxManage convertfromraw target/disk.img target/hunt_os.vdi --format VDI
    ```
- **VMware Workstation / Player / Fusion:**
  - Create Custom VM (Other 64-bit / Linux 64-bit, BIOS firmware), attach `target/hunt_base_no_tor.iso` on IDE CD-ROM (`0:0`) or convert raw disk via `qemu-img convert -f raw -O vmdk target/disk.img target/hunt_os.vmdk`.

---

## 4. Per-Device Failure Recording Sheet (Manual Run Log)

Record observed boot stage (`S1`, `S2`, `K`, `GUI`, `SHELL`), display output, input (keyboard/touchpad/USB), networking, storage, and failure messages per physical/VM target below:

| Target Device | Hardware / VM Specs (CPU, Firmware BIOS/CSM vs UEFI, Storage, GPU, NIC) | Boot Result (`PASS` / `FAIL` + Stage Reached) | Display / Input / Storage / Network Behavior | Exact Error / Serial / Panic Output Recorded |
| :--- | :--- | :--- | :--- | :--- |
| **1. Real Machine (Intel)** | Model: `<fill>` / CPU: `<fill>` / Firmware: BIOS/CSM / Storage: `<fill>` | `PENDING MANUAL RUN` | Display: `<fill>` / PS/2 or USB KB: `<fill>` | `<record serial/screen failure>` |
| **2. Real Machine (AMD)** | Model: `<fill>` / CPU: `<fill>` / Firmware: BIOS/CSM / Storage: `<fill>` | `PENDING MANUAL RUN` | Display: `<fill>` / PS/2 or USB KB: `<fill>` | `<record serial/screen failure>` |
| **3. Real Machine (Laptop)** | Model: `<fill>` / CPU: `<fill>` / Firmware: `<fill>` / Touchpad: `<fill>` | `PENDING MANUAL RUN` | Battery/Thermal/Screen/Input: `<fill>` | `<record serial/screen failure>` |
| **4. Oracle VirtualBox** | Version: `<fill>` / Chipset: PIIX3/ICH9 / Graphics: VBoxVGA/VMSVGA / NIC: e1000 | `PENDING MANUAL RUN` | Optical ISO (`hunt_base_no_tor.iso`) vs VDI: `<fill>` | `<record COM1 log failure>` |
| **5. VMware** | Version: `<fill>` / Firmware: BIOS / Display: SVGA-II / Disk: IDE/SATA | `PENDING MANUAL RUN` | Optical ISO (`hunt_base_no_tor.iso`) vs VMDK: `<fill>` | `<record serial/screen failure>` |
