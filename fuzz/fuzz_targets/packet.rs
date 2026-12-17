#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|input: &[u8]| {
    let _ = nexv_sync::Packet::decode(input);
});
