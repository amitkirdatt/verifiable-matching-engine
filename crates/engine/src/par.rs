//! Maps a slice on scoped threads, keeping the results in order.

use std::num::NonZeroUsize;
use std::sync::OnceLock;
use std::thread;

/// Most threads [`map`] uses.
const MAX_THREADS: usize = 16;

/// Fewest items a thread is given; shorter slices map on the caller.
const MIN_PER_THREAD: usize = 64;

/// How many threads [`map`] uses at most on this machine.
pub fn threads() -> usize {
    static THREADS: OnceLock<usize> = OnceLock::new();
    *THREADS.get_or_init(|| {
        thread::available_parallelism()
            .map_or(1, NonZeroUsize::get)
            .min(MAX_THREADS)
    })
}

/// `items.iter().map(f).collect()` on scoped threads; the last part, and a
/// part whose thread cannot start, are mapped on the calling thread.
pub fn map<'a, T: Sync, U: Send>(items: &'a [T], f: impl Fn(&'a T) -> U + Sync) -> Vec<U> {
    map_min(items, MIN_PER_THREAD, f)
}

/// [`map`], giving each thread at least `min_per_thread` items (0: all on
/// the calling thread).
pub(crate) fn map_min<'a, T: Sync, U: Send>(
    items: &'a [T],
    min_per_thread: usize,
    f: impl Fn(&'a T) -> U + Sync,
) -> Vec<U> {
    let n = items.len();
    let parts = threads()
        .min(n.checked_div(min_per_thread).unwrap_or(0))
        .max(1);
    if parts == 1 {
        return items.iter().map(&f).collect();
    }
    let per = n.div_ceil(parts);
    let f = &f;
    let mut chunks = items.chunks(per);
    let last = chunks.next_back().unwrap_or_default();
    thread::scope(|s| {
        let spawned: Vec<_> = chunks
            .map(|part| {
                thread::Builder::new()
                    .spawn_scoped(s, move || part.iter().map(f).collect::<Vec<U>>())
                    .map_err(|_| part)
            })
            .collect();
        let tail: Vec<U> = last.iter().map(f).collect();
        let mut out = Vec::with_capacity(n);
        for part in spawned {
            match part {
                Ok(handle) => match handle.join() {
                    Ok(v) => out.extend(v),
                    Err(e) => std::panic::resume_unwind(e),
                },
                Err(part) => out.extend(part.iter().map(f)),
            }
        }
        out.extend(tail);
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every length, short or split across threads, gives the sequential
    /// result in order.
    #[test]
    fn map_equals_the_sequential_map() {
        for n in [0usize, 1, 63, 64, 65, 128, 129, 1_000, 10_007] {
            let items: Vec<u64> = (0..n as u64).collect();
            let want: Vec<u64> = items.iter().map(|x| x * 3 + 1).collect();
            assert_eq!(map(&items, |x| x * 3 + 1), want, "n = {n}");
            for min in [1, 2, 7] {
                assert_eq!(map_min(&items, min, |x| x * 3 + 1), want, "n = {n}");
            }
        }
    }

    /// Results may borrow from the items.
    #[test]
    fn results_can_borrow_items() {
        let items: Vec<String> = (0..500).map(|i| i.to_string()).collect();
        let got = map(&items, String::as_str);
        assert!(got
            .iter()
            .zip(&items)
            .all(|(g, i)| std::ptr::eq(*g, i.as_str())));
    }
}
