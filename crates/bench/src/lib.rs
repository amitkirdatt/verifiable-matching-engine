//! `vme-bench`: benchmarks for the engine and the verifier. A test tool: it
//! signs with the TEST ONLY keys and is the only code that reads a clock.

#[cfg(any(test, feature = "test-keys"))]
pub mod measure;
pub mod results;
pub mod stats;
#[cfg(any(test, feature = "test-keys"))]
pub mod workload;
