//! Fuzz checks: each takes arbitrary bytes and asserts what must hold.
//! `fuzz/` runs them under libFuzzer. Signs with the TEST ONLY keys.

#[cfg(any(test, feature = "test-keys"))]
mod checks;
#[cfg(any(test, feature = "test-keys"))]
pub use checks::{decode, ops, replay_bytes, Reach};
