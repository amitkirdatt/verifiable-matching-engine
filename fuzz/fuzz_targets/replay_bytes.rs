#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    vme_fuzz::replay_bytes(data);
});
