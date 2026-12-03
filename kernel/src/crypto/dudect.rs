// ============================================================================
// Hunt OS - Dudect-Style Constant-Time Side-Channel Verification
// Method:
// - Reparaz, Balasch, Verbauwhede (DATE 2017): "Dude, is my code constant time?"
// - Measures serialized `LFENCE; RDTSC` cycle counts across two secret classes
//   (e.g. matching early vs mismatching early), trims extreme scheduler outliers
//   (percentile cropping), and computes Welch's t-statistic using integer arithmetic
//   (soft-float compatible, zero SSE/x87).
// ============================================================================

use subtle::ConstantTimeEq;
use crate::serial_print;
use super::csprng::read_rdtsc_serialized;

const NUM_SAMPLES: usize = 200;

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

/// Sort cycle array in place (insertion sort for N=200) and drop top 15% scheduler outliers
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

    // Drop top 20% extreme outliers (VM preemption / TCG JIT jitter) & bottom 5%
    let start = NUM_SAMPLES / 20;      // 10
    let end = (NUM_SAMPLES * 4) / 5;   // 160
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
    // Standard error squared = v1/n1 + v2/n2
    let se_sq = (v1 / n1) + (v2 / n2);
    if se_sq == 0 {
        return 0;
    }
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

/// Execute dudect-style constant-time timing checks on constant-time tag & scalar equality
pub fn run_dudect_constant_time_checks() -> Result<(), &'static str> {
    let mut class_a = [0u64; NUM_SAMPLES];
    let mut class_b = [0u64; NUM_SAMPLES];

    let target = [0x5Au8; 64];
    let mut eq_buf = [0x5Au8; 64];
    let mut early_mismatch = [0x5Au8; 64];
    early_mismatch[0] ^= 0xFF; // Early mismatch at byte 0

    // Warm-up passes to eliminate cold cache / QEMU TCG first-block translation bias
    for _ in 0..32 {
        let _ = target.ct_eq(&eq_buf);
        let _ = target.ct_eq(&early_mismatch);
    }

    // Interleaved measurement (Class A vs Class B) to eliminate drift bias
    for i in 0..NUM_SAMPLES {
        // Class A (Full 64-byte match)
        // SAFETY: Volatile read prevents constant folding of timing target.
        let t0 = read_rdtsc_serialized();
        let res_a = unsafe {
            let lhs = core::ptr::read_volatile(&target);
            let rhs = core::ptr::read_volatile(&eq_buf);
            bool::from(lhs.ct_eq(&rhs))
        };
        let t1 = read_rdtsc_serialized();
        class_a[i] = t1.wrapping_sub(t0);
        let _ = unsafe { core::ptr::read_volatile(&res_a) };

        // Class B (Byte 0 mismatch)
        let t2 = read_rdtsc_serialized();
        let res_b = unsafe {
            let lhs = core::ptr::read_volatile(&target);
            let rhs = core::ptr::read_volatile(&early_mismatch);
            bool::from(lhs.ct_eq(&rhs))
        };
        let t3 = read_rdtsc_serialized();
        class_b[i] = t3.wrapping_sub(t2);
        let _ = unsafe { core::ptr::read_volatile(&res_b) };
    }

    let t_x100 = welch_abs_t_x100(&mut class_a, &mut class_b);
    print_t_stat("[DUDECT] subtle::ct_eq Welch |t|-stat (threshold < 04.50): ", t_x100)?;

    // Reject only strong timing leakage (threshold |t| < 4.50 per dudect paper)
    if t_x100 >= 450 {
        return Err("DUDECT timing leak detected in subtle::ct_eq!");
    }

    let _ = (&mut eq_buf, &mut early_mismatch);
    serial_print("[DUDECT] Constant-time side-channel check PASSED\n")?;
    Ok(())
}
