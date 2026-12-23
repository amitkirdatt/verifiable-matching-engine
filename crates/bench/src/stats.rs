//! Latency statistics in integer nanoseconds: nearest-rank percentiles of
//! the sorted samples.

/// The percentiles every latency table reports, in permille: p50, p90,
/// p99, p99.9 and the maximum.
pub const PERMILLES: [u64; 5] = [500, 900, 990, 999, 1000];

/// Column names for [`PERMILLES`].
pub const COLUMNS: [&str; 5] = ["p50_ns", "p90_ns", "p99_ns", "p999_ns", "max_ns"];

/// The nearest-rank percentile `permille`/1000 of `sorted` (ascending), or
/// `None` if there are no samples.
#[must_use]
pub fn percentile(sorted: &[u64], permille: u64) -> Option<u64> {
    let n = u64::try_from(sorted.len()).ok()?;
    if n == 0 {
        return None;
    }
    // rank = ceil(permille × n / 1000), at least 1.
    let rank = permille
        .min(1000)
        .checked_mul(n)?
        .checked_add(999)?
        .checked_div(1000)?
        .max(1);
    sorted
        .get(usize::try_from(rank.checked_sub(1)?).ok()?)
        .copied()
}

/// Whether `n` samples support the percentile `permille`:
/// n × (1000 − permille) ≥ 1000. The maximum is always supported.
#[must_use]
pub fn supported(n: u64, permille: u64) -> bool {
    permille >= 1000
        || n.checked_mul(1000u64.saturating_sub(permille))
            .is_none_or(|x| x >= 1000)
}

/// Sorts `samples` and returns its [`PERMILLES`] percentiles, each `None`
/// when unsupported; `None` if there are no samples.
#[must_use]
pub fn summary(samples: &mut [u64]) -> Option<[Option<u64>; 5]> {
    samples.sort_unstable();
    let n = u64::try_from(samples.len()).ok()?;
    if n == 0 {
        return None;
    }
    Some(PERMILLES.map(|p| {
        if supported(n, p) {
            percentile(samples, p)
        } else {
            None
        }
    }))
}

/// The median of `samples` (the lower one for an even count).
#[must_use]
pub fn median(samples: &mut [u64]) -> Option<u64> {
    samples.sort_unstable();
    percentile(samples, 500)
}

/// `count` items in `ns` nanoseconds, as items per second, rounded down.
#[must_use]
pub fn per_second(count: u64, ns: u64) -> Option<u64> {
    let per = u128::from(count)
        .checked_mul(1_000_000_000)?
        .checked_div(u128::from(ns))?;
    u64::try_from(per).ok()
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank_on_hand_checked_samples() {
        let s: Vec<u64> = (1..=10).collect();
        // ceil(0.5 × 10) = 5th, ceil(0.9 × 10) = 9th, ceil(0.99 × 10) =
        // 10th; the maximum is the last.
        assert_eq!(percentile(&s, 500), Some(5));
        assert_eq!(percentile(&s, 900), Some(9));
        assert_eq!(percentile(&s, 990), Some(10));
        assert_eq!(percentile(&s, 1000), Some(10));
        assert_eq!(percentile(&s, 0), Some(1));
        assert_eq!(percentile(&[7], 999), Some(7));
        assert_eq!(percentile(&[], 500), None);
    }

    #[test]
    fn summaries_are_ordered_and_end_at_the_maximum() {
        let mut s: Vec<u64> = (0..1_001).map(|i| (i * 7919) % 1_001).collect();
        let [p50, p90, p99, p999, max] = summary(&mut s).unwrap().map(Option::unwrap);
        assert!(p50 <= p90 && p90 <= p99 && p99 <= p999 && p999 <= max);
        assert_eq!(max, 1_000);
        // Each percentile has at least its share of samples at or below.
        for (v, p) in [p50, p90, p99, p999].into_iter().zip(PERMILLES) {
            let at_or_below = s.iter().filter(|x| **x <= v).count() as u64;
            assert!(at_or_below * 1000 >= p * 1_001);
        }
        assert_eq!(summary(&mut []), None);
    }

    /// A percentile is reported only when n × (1000 − p) ≥ 1000.
    #[test]
    fn percentiles_need_enough_samples() {
        let mut nine: Vec<u64> = (1..=9).collect();
        assert_eq!(
            summary(&mut nine),
            Some([Some(5), None, None, None, Some(9)])
        );
        let mut hundred: Vec<u64> = (1..=100).collect();
        assert_eq!(
            summary(&mut hundred),
            Some([Some(50), Some(90), Some(99), None, Some(100)])
        );
        let mut thousand: Vec<u64> = (1..=1_000).collect();
        assert!(summary(&mut thousand).unwrap().iter().all(Option::is_some));
    }

    #[test]
    fn rates_are_integer_and_refuse_zero_time() {
        assert_eq!(per_second(3, 1_500_000_000), Some(2));
        assert_eq!(per_second(100_000, 1_000_000_000), Some(100_000));
        assert_eq!(per_second(1, 0), None);
        assert_eq!(median(&mut [5, 1, 9, 3]), Some(3));
    }
}
