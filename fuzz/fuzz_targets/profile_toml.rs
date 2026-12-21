#![no_main]
use ja4ke_core::Profile;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    if let Ok(p) = Profile::from_toml(text) {
        let again = Profile::from_toml(&p.to_toml()).expect("own output parses");
        assert_eq!(p.to_toml(), again.to_toml());
        let _ = p.validate();
        let _ = p.diff(&again);
    }
});
