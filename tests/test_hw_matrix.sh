#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

DISK_IMG="target/disk.img"
ISO_IMG="target/hunt_base_no_tor.iso"

if [[ ! -f "${DISK_IMG}" || ! -f "${ISO_IMG}" ]]; then
    make iso
fi

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

run_profile() {
    local name="$1"
    shift
    echo "==> [HW-MATRIX] Testing profile: ${name}"
    set +e
    qemu-system-x86_64 "$@" -serial stdio -display none -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
    local rc=$?
    set -e
    if [[ "${rc}" -ne 33 ]]; then
        echo "FAIL: Profile '${name}' exited with rc=${rc} (expected 33)"
        tail -n 25 "${LOG_FILE}"
        exit 1
    fi
    if ! grep -q "\[K\] 64-bit Rust kernel milestone reached successfully" "${LOG_FILE}"; then
        echo "FAIL: Profile '${name}' missed final kernel milestone marker"
        exit 1
    fi
    echo "    [OK] Profile '${name}' booted & passed cleanly (rc=33)."
}

# 1. Host Intel silicon via KVM (when /dev/kvm is accessible)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    run_profile "kvm-host-cpu" -enable-kvm -cpu host -vga std -drive "format=raw,file=${DISK_IMG}"
else
    echo "==> [HW-MATRIX] Skipping -enable-kvm (/dev/kvm inaccessible on runner)"
fi

# 2. Intel Skylake client profile
run_profile "intel-skylake" -cpu Skylake-Client -vga std -drive "format=raw,file=${DISK_IMG}"

# 3. AMD EPYC / Zen CPUID profile
run_profile "amd-epyc" -cpu EPYC -vga std -drive "format=raw,file=${DISK_IMG}"

# 4. Modern Q35 PCIe/ICH9 Laptop chipset + xHCI USB 3.0 controller
run_profile "q35-laptop-xhci" -M q35 -vga std -device qemu-xhci -drive "format=raw,file=${DISK_IMG}"

# 5. VMware SVGA-II display adapter emulation
run_profile "vmware-svga" -vga vmware -drive "format=raw,file=${DISK_IMG}"

# 6. El Torito Hard Disk Emulation ISO boot (VirtualBox / VMware / Legacy BIOS CDROM)
run_profile "el-torito-iso" -vga std -cdrom "${ISO_IMG}" -boot d

# 7. Serial-less laptop configuration (-serial none -> must not hang or fail)
echo "==> [HW-MATRIX] Testing profile: serial-less-laptop (-serial none)"
set +e
qemu-system-x86_64 -vga std -drive "format=raw,file=${DISK_IMG}" -serial none -display none -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
rc_noserial=$?
set -e
if [[ "${rc_noserial}" -ne 33 ]]; then
    echo "FAIL: Profile 'serial-less-laptop' exited with rc=${rc_noserial} (expected 33)"
    cat "${LOG_FILE}"
    exit 1
fi
echo "    [OK] Profile 'serial-less-laptop' booted & completed cleanly (rc=33)."

echo "==> [HW-MATRIX PASSED] All hardware CPU, Q35, VMware SVGA, ISO, and serial-less profiles verified!"
