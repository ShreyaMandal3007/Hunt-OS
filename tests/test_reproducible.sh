#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

TMP_DIR=$(mktemp -d)
trap 'rm -rf "${TMP_DIR}"' EXIT

ARTIFACTS=(
    "target/stage1.bin"
    "target/stage2.bin"
    "target/hello_app.elf"
    "target/hello_app.happ"
    "target/anomaly_service.happ"
    "target/compositor_svc.happ"
    "target/hunt_kernel_stripped.elf"
    "target/disk.img"
    "target/hunt_base_no_tor.iso"
)

echo "==> [REPRO] Build 1/2 from completely clean tree..."
make clean >/dev/null
make iso

sha256sum "${ARTIFACTS[@]}" > "${TMP_DIR}/hashes_build1.txt"

echo "==> [REPRO] Build 2/2 from completely clean tree (zero incremental cache)..."
make clean >/dev/null
make iso

sha256sum "${ARTIFACTS[@]}" > "${TMP_DIR}/hashes_build2.txt"

echo "==> [REPRO] Build 1 SHA-256 checksums:"
cat "${TMP_DIR}/hashes_build1.txt"

if ! diff -u "${TMP_DIR}/hashes_build1.txt" "${TMP_DIR}/hashes_build2.txt"; then
    echo "FAIL: Non-deterministic build detected across clean Build 1 and Build 2!"
    exit 1
fi

echo "==> [REPRO PASSED] 100% bit-identical builds verified across 2 clean independent runs!"
