#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|input: &[u8]| {
    if let Ok(values) = nexv_vault::parse_dotenv(input) {
        for (name, value) in values {
            assert!(nexv_vault::validate_name(&name).is_ok());
            assert!(!value.expose().contains(&0));
            assert!(std::str::from_utf8(value.expose()).is_ok());
        }
    }
});
