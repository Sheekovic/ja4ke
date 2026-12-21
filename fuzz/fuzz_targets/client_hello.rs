#![no_main]
use ja4ke_core::clienthello::{extract_handshake, ClientHello};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(Some(hs)) = extract_handshake(data) {
        if let Ok(hello) = ClientHello::parse_handshake(&hs) {
            let _ = hello.ja4().fingerprint();
            let _ = hello.ja4().raw();
        }
    }
});
