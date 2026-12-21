#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| ja4ke_client::fuzzing::websocket_frames(data));
