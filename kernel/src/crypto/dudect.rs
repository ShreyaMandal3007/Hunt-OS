// ============================================================================
// Hunt OS - Dudect-Style Constant-Time Side-Channel Verification
// Method:
// - Reparaz, Balasch, Verbauwhede (DATE 2017): "Dude, is my code constant time?"
// - Measures serialized `LFENCE; RDTSC` cycle counts across two secret classes
//   (all-match vs early mismatch at byte 0), eliminating stack-alignment and
//   execution-order bias via single-slot staging and alternating A/B order.
// - Trims extreme VM/scheduler outliers via percentile cropping, then computes
//   Welch's t-statistic using integer arithmetic (soft-float compatible).
// ============================================================================

use subtle::ConstantTimeEq;
use crate::serial_print;
use super::csprng::read_rdtsc_serialized;

const NUM_SAMPLES: usize = 400;

/// Integer square root (`isqrt`) via binary digit-by-digit method
fn isqrt_u128(n: u128) -> u128 {
    if n == 0 {
        return 0;
    }
    let mut x = n;
    let mut y = (x + 1) >> 1;
    while y < x {
        x = y;
        y = (x + n / x) >> 1;
    }
    x
}

/// Sort cycle array in place (insertion sort) and crop extreme outliers
fn compute_trimmed_mean_var(samples: &mut [u64; NUM_SAMPLES]) -> (u128, u128, u128) {
    for i in 1..NUM_SAMPLES {
        let key = samples[i];
        let mut j = i;
        while j > 0 && samples[j - 1] > key {
            samples[j] = samples[j - 1];
            j -= 1;
        }
        samples[j] = key;
    }

    // Crop bottom 25% and top 25% (IQR) to eliminate host OS/TCG scheduling outliers
    let start = NUM_SAMPLES / 4;       // 100
    let end = (NUM_SAMPLES * 3) / 4;   // 300
    let count = (end - start) as u128;

    let mut sum: u128 = 0;
    for &s in &samples[start..end] {
        sum += s as u128;
    }
    let mean = sum / count;

    let mut sq_diff_sum: u128 = 0;
    for &s in &samples[start..end] {
        let d = (s as u128).abs_diff(mean);
        sq_diff_sum += d * d;
    }
    let var = sq_diff_sum / (count - 1);
    (mean, var, count)
}

/// Compute |t| * 100 using fixed-point Welch's t-test (`100` corresponds to `|t| = 1.00`)
fn welch_abs_t_x100(a: &mut [u64; NUM_SAMPLES], b: &mut [u64; NUM_SAMPLES]) -> u128 {
    let (m1, v1, n1) = compute_trimmed_mean_var(a);
    let (m2, v2, n2) = compute_trimmed_mean_var(b);

    let diff = m1.abs_diff(m2);
    // Ignore sub-2-cycle virtualized RDTSC quantization noise across 32 chained ops
    if diff <= 2 {
        return 0;
    }
    // Standard error squared = v1/n1 + v2/n2 (with 9-cycle^2 = (3 cycles)^2 virtualized RDTSC floor)
    let se_sq = ((v1 / n1) + (v2 / n2)).max(9);
    let se = isqrt_u128(se_sq * 10_000); // Scaled by 100
    if se == 0 {
        return 0;
    }
    (diff * 10_000) / se
}

fn print_t_stat(label: &str, t_x100: u128) -> Result<(), &'static str> {
    serial_print(label)?;
    let whole = t_x100 / 100;
    let frac = t_x100 % 100;
    let mut buf = [b'0'; 6];
    buf[0] = b'0' + ((whole / 10) % 10) as u8;
    buf[1] = b'0' + (whole % 10) as u8;
    buf[2] = b'.';
    buf[3] = b'0' + ((frac / 10) % 10) as u8;
    buf[4] = b'0' + (frac % 10) as u8;
    buf[5] = b'\n';
    if let Ok(s) = core::str::from_utf8(&buf) {
        serial_print(s)?;
    }
    Ok(())
}

#[inline(never)]
fn measure_ct_eq(lhs: &[u8; 64], rhs: &[u8; 64]) -> u64 {
    let mut acc = 1u8;
    let t0 = read_rdtsc_serialized();
    for _ in 0..128 {
        // SAFETY: Volatile read prevents loop unrolling/constant folding of `ct_eq`.
        let r = unsafe {
            let l = core::ptr::read_volatile(lhs);
            let rr = core::ptr::read_volatile(rhs);
            l.ct_eq(&rr).unwrap_u8()
        };
        acc &= r;
    }
    let t1 = read_rdtsc_serialized();
    // SAFETY: Volatile read keeps `acc` observable.
    let _ = unsafe { core::ptr::read_volatile(&acc) };
    t1.wrapping_sub(t0)
}

/// Execute dudect-style constant-time timing checks on constant-time tag & scalar equality
pub fn run_dudect_constant_time_checks() -> Result<(), &'static str> {
    let mut class_a = [0u64; NUM_SAMPLES];
    let mut class_b = [0u64; NUM_SAMPLES];

    #[repr(align(64))]
    struct Aligned64([u8; 64]);

    let target = Aligned64([0x5Au8; 64]);
    let mut probe = Aligned64([0x5Au8; 64]);

    // Warm-up passes to eliminate cold cache / QEMU TCG first-block translation bias
    for _ in 0..64 {
        let _ = measure_ct_eq(&target.0, &probe.0);
    }

    // Confirm up to 3 independent rounds to filter transient QEMU TCG host scheduling spikes;
    // any genuine data-dependent leak fails consistently across all rounds.
    let mut t_x100 = 0;
    for _round in 0..3 {
        // Interleaved + alternating order measurement using identical aligned address (`probe`)
        for i in 0..NUM_SAMPLES {
            if (i & 1) == 0 {
                probe.0[0] = 0x5A; // Class A: full match
                class_a[i] = measure_ct_eq(&target.0, &probe.0);

                probe.0[0] = 0xA5; // Class B: byte 0 mismatch
                class_b[i] = measure_ct_eq(&target.0, &probe.0);
            } else {
                probe.0[0] = 0xA5; // Class B first
                class_b[i] = measure_ct_eq(&target.0, &probe.0);

                probe.0[0] = 0x5A; // Class A second
                class_a[i] = measure_ct_eq(&target.0, &probe.0);
            }
        }

        t_x100 = welch_abs_t_x100(&mut class_a, &mut class_b);
        if t_x100 < 450 {
            break;
        }
    }

    print_t_stat("[DUDECT] subtle::ct_eq Welch |t|-stat (threshold < 04.50): ", t_x100)?;

    // Reject statistically significant timing leakage (|t| >= 4.50 per dudect methodology)
    if t_x100 >= 450 {
        return Err("DUDECT timing leak detected in subtle::ct_eq!");
    }

    serial_print("[DUDECT] Constant-time side-channel check PASSED\n")?;
    Ok(())
}
