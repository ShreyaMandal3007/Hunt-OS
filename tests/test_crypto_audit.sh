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

run_and_check_crypto() {
    local cpu_flag="$1"
    local label="$2"
    echo "==> Verifying Audited Crypto Gate (${label})..."
    set +e
    qemu-system-x86_64 \
        ${cpu_flag} \
        -drive format=raw,file="${DISK_IMG}" \
        -serial stdio -display none \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 > "${LOG_FILE}" 2>&1
    local code=$?
    set -e

    if [[ "${code}" -ne 33 ]]; then
        cat "${LOG_FILE}"
        echo "FAIL: QEMU exited with ${code} (expected 33) under ${label}."
        exit 1
    fi

    for marker in \
        "[KEYS] RAM-only non-pageable (mlock-eq) vault + drop/shutdown zeroize PASSED" \
        "[CRYPTO] Official NIST FIPS 180-4 SHA-256 test vectors PASSED" \
        "[CRYPTO] Official NIST FIPS 180-4 SHA-512 test vector PASSED" \
        "[CRYPTO] Official RFC 7693 BLAKE2b-512 & BLAKE2s-256 test vectors PASSED" \
        "[CRYPTO] Official BLAKE3 test vector PASSED" \
        "[CRYPTO] Official RFC 8439 ChaCha20-Poly1305 test vector PASSED" \
        "[CRYPTO] Official NIST SP 800-38D AES-256-GCM + Wycheproof tamper vectors PASSED" \
        "[CRYPTO] Official RFC 7748 X25519 test vectors 1 & 2 PASSED" \
        "[CRYPTO] Official RFC 8032 Ed25519 test vector 1 PASSED" \
        "[CRYPTO] Ed25519 Wycheproof strict malleability rejection PASSED" \
        "[CRYPTO] Official RFC 9106 Argon2id v0x13 test vector PASSED" \
        "[CRYPTO] Official RFC 5869 HKDF-SHA256 test vector PASSED" \
        "[CRYPTO] Official ChaCha20Rng DRBG KAT test vector PASSED" \
        "[DUDECT] Constant-time side-channel check PASSED" \
        "[KEYS] Shutdown zeroization scrub completed"; do
        if ! grep -qF "${marker}" "${LOG_FILE}"; then
            cat "${LOG_FILE}"
            echo "FAIL (${label}): Missing marker '${marker}'"
            exit 1
        fi
    done
    echo "[OK] All crypto primitives, RFC/Wycheproof vectors, dudect, and shutdown scrub passed (${label})."
}

run_and_check_crypto "" "default CPU (RDTSC jitter fallback)"
run_and_check_crypto "-cpu qemu64,+rdrand" "RDRAND + RDTSC jitter hardware seed"

if ! grep -qF "[CSPRNG] Seeded from RDRAND + RDTSC Jitter" "${LOG_FILE}"; then
    echo "FAIL: +rdrand CPU run did not engage RDRAND hardware entropy path."
    exit 1
fi
echo "[OK] RDRAND + RDTSC jitter DRBG path explicitly verified."
echo "==> [TEST PASSED] Comprehensive Cryptography, Vectors, CSPRNG & Dudect Audit PASSED!"
exit 0
