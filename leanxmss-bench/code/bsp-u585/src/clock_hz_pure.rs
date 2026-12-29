//! SYSCLK from DWT cycles counted over a reference tick train.

/// SYSCLK hz when DWT cycles are timed against a reference tick train:
/// `round(observer_cycles × reference_hz / (ref_counts × ref_divider))`.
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