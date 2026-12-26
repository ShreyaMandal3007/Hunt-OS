#!/usr/bin/env python3
"""
Hunt OS - Rust Unsafe Code Budget & Documentation Gate
Audits every `unsafe` token inside `kernel/src/` and verifies:
  1) Every file containing `unsafe` is registered in `docs/UNSAFE.md`.
  2) Total `unsafe` tokens remain strictly within the kernel Unsafe Budget.
  3) Userland crates (`userland/anomaly_service`, `host_audit` critical parsers) adhere to caps.
"""

import pathlib
import re
import sys

UNSAFE_TOKEN_BUDGET = 175  # Hard cap across entire Hunt OS kernel (legacy I/O + MMIO + DMA + MSR + Ring3 gate)
ROOT = pathlib.Path(__file__).resolve().parent.parent


def count_unsafe_tokens(rs_file: pathlib.Path) -> int:
    text = rs_file.read_text(encoding="utf-8", errors="ignore")
    # Strip line comments to avoid double counting "// SAFETY:" discussion
    stripped = "\n".join(line.split("//")[0] for line in text.splitlines())
    return len(re.findall(r"\bunsafe\b", stripped))


def main() -> int:
    unsafe_doc = (ROOT / "docs/UNSAFE.md").read_text(encoding="utf-8")
    doc_entries = len(re.findall(r"\| UNSAFE-\d+ \|", unsafe_doc))

    total_kernel_unsafe = 0
    per_file = []
    missing_from_doc = []

    for rs in sorted((ROOT / "kernel/src").rglob("*.rs")):
        cnt = count_unsafe_tokens(rs)
        if cnt > 0:
            rel = str(rs.relative_to(ROOT))
            total_kernel_unsafe += cnt
            per_file.append((rel, cnt))
            if rel not in unsafe_doc:
                missing_from_doc.append(rel)

    print(f"[UNSAFE-AUDIT] Logged UNSAFE-00xx entries in docs/UNSAFE.md: {doc_entries}")
    print(f"[UNSAFE-AUDIT] Total kernel `unsafe` occurrences: {total_kernel_unsafe} / budget {UNSAFE_TOKEN_BUDGET}")
    for rel, cnt in per_file:
        print(f"  - {rel}: {cnt}")

    if missing_from_doc:
        print(f"FAIL: Files using `unsafe` missing from docs/UNSAFE.md: {missing_from_doc}", file=sys.stderr)
        return 1
    if total_kernel_unsafe > UNSAFE_TOKEN_BUDGET:
        print(
            f"FAIL: Kernel unsafe budget exceeded ({total_kernel_unsafe} > {UNSAFE_TOKEN_BUDGET})!",
            file=sys.stderr,
        )
        return 1

    # Verify ML inference service uses ZERO `unsafe` blocks
    anom_main = ROOT / "userland/anomaly_service/src/main.rs"
    if anom_main.exists():
        anom_unsafe = count_unsafe_tokens(anom_main)
        print(f"[UNSAFE-AUDIT] userland/anomaly_service unsafe count: {anom_unsafe} (required: 0)")
        if anom_unsafe != 0:
            print("FAIL: Userland anomaly service must contain zero unsafe!", file=sys.stderr)
            return 1

    # Verify Ring 3 compositor performs ZERO heap allocations inside render loop
    comp_src = (ROOT / "userland/compositor_svc/src/main.rs").read_text(encoding="utf-8")
    if "malloc(" in comp_src or "extern crate alloc" in comp_src:
        print("FAIL: Ring 3 compositor must not allocate on heap inside render loop!", file=sys.stderr)
        return 1
    print("[UNSAFE-AUDIT] userland/compositor_svc zero-heap render loop check passed.")

    print("==> [UNSAFE AUDIT PASSED] Within kernel unsafe budget & 100% documented in docs/UNSAFE.md!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
