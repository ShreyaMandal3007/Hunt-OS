#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

DISK_IMG="target/disk.img"
if [[ ! -f "${DISK_IMG}" ]]; then
    make disk
fi

LOG_FILE=$(mktemp)
trap 'rm -f "${LOG_FILE}"' EXIT

echo "==> Running Desktop GUI, Tiling WM, Shell/Tools, Personas, libc-lite Ring 3 & Signed .happ Milestone Test..."
set +e
qemu-system-x86_64 \
    -vga std \
    -drive format=raw,file="${DISK_IMG}" \
    -serial stdio -display none \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
CODE=$?
set -e

cat "${LOG_FILE}"

if [[ "${CODE}" -ne 33 ]]; then
    echo "FAIL: QEMU exited with code ${CODE} (expected 33)."
    exit 1
fi
echo "[OK] QEMU isa-debug-exit returned code 33."

for marker in \
    "[PERSONA] Verified Anon-Tor <-> Work-WG <-> Research switch" \
    "[HAPP-LOADER] Unsigned app bundle REJECTED cleanly (UnsignedApp)" \
    "[HAPP-LOADER] Signed over-privileged app REJECTED cleanly (OverPrivilegedManifest)" \
    "[HAPP-LOADER] Ed25519 signature & capability manifest verified for 'hello_limited_app'" \
    "[USER-RING3] hello_app started via libc-lite _start (CPL=3)" \
    "[USER-RING3] libc-lite malloc(64) verified" \
    "[USER-RING3] Camera access properly DENIED (EACCES)" \
    "[LIBC-LITE] Ring 3 hello_app ran in CPL=3 via syscall/sysretq & exited 0 PASSED" \
    "[SHELL] Tab completion ('dis' -> 'disasm') PASSED" \
    "[SHELL] History, Pipes, Job Control, ANSI Colors & Scripting PASSED" \
    "[TOOLS] hex, disasm, kmem & why (origin/caps/connections) PASSED" \
    "[FB] Bochs VBE linear framebuffer initialized (1024x768x32)" \
    "[WM] Master-Stack Tiling WM verified" \
    "[TRUSTED-INPUT] Untrusted background toggle REJECTED cleanly" \
    "[TRUSTED-INPUT] Hardware SAS (Ctrl+Alt+Home) verified -> Kernel Trusted Path ACTIVE" \
    "[GUI-MILESTONE] Booted to GUI Compositor & Tiling WM (1024x768x32) PASSED" \
    "[GUI-MILESTONE] Hunt Terminal (\`hsh\`) rendered with ANSI tools & scripts PASSED" \
    "[GUI-MILESTONE] Quick-Settings Tor/VPN toggled cleanly via Trusted Input Path PASSED" \
    "[GUI-MILESTONE] Signed Limited-Capability Ring 3 app executed & confined PASSED"; do
    if ! grep -qF "${marker}" "${LOG_FILE}"; then
        echo "FAIL: Missing GUI/Userland milestone marker: ${marker}"
        exit 1
    fi
done

echo "==> [MILESTONE PASSED] Boot to GUI, Terminal, Tor/VPN Toggle, Personas, Signed App & libc-lite PASSED!"
exit 0
