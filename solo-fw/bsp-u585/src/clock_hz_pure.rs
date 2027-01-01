//! DWT-vs-reference-clock frequency: HSE measure (counted clock unknown) vs SYSCLK measure.

/// HSE (or counted-clock) hz when the observer runs at known `reference_hz`:
/// `round(ref_counts × ref_divider × reference_hz / observer_cycles)`.
pub fn hz_from_ref_counts(
    ref_counts: u32,
    ref_divider: u32,
    reference_hz: u32,
    observer_cycles: u32,
) -> Option<u32> {
    if observer_cycles == 0 {
        return None;
    }
    let num = ref_counts as u64 * ref_divider as u64 * reference_hz as u64;
    let den = observer_cycles as u64;
    let rounded = (num + den / 2) / den;
    if rounded > u32::MAX as u64 {
        None
    } else {
        Some(rounded as u32)
    }
}

/// SYSCLK hz when DWT cycles are timed against a reference tick train:
/// `round(observer_cycles × reference_hz / (ref_counts × ref_divider))`.
#[allow(dead_code)]
pub fn sysclk_from_ref(
    observer_cycles: u32,
    ref_counts: u32,
    ref_divider: u32,
    reference_hz: u32,
) -> Option<u32> {
    let denom = ref_counts as u64 * ref_divider as u64;
    if denom == 0 {
        return None;
    }
    let num = observer_cycles as u64 * reference_hz as u64;
    let rounded = (num + denom / 2) / denom;
    if rounded > u32::MAX as u64 {
        None
    } else {
        Some(rounded as u32)
    }
}