#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|input: &[u8]| {
    if let Ok(config) = nexv_vault::Config::parse(input) {
        config.validate().unwrap();
    }
});
