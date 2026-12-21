//! A stable-Rust stand-in for the cargo-fuzz targets in `fuzz/`: each parser
//! gets thousands of random inputs and mutations of valid ones, and must not
//! panic. (The fuzz job in CI runs the real fuzzer on nightly.)

use ja4ke_client::fuzzing;
use ja4ke_core::clienthello::{extract_handshake, ClientHello};
use ja4ke_core::Profile;

/// xorshift64*: deterministic, so a failure is reproducible.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Byte flips, insertions, deletions, splices and length-field edits.
fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for _ in 0..1 + rng.below(8) {
        match rng.below(6) {
            0 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] ^= 1 << rng.below(8);
            }
            1 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] = [0, 0xff, 0x7f, 0x80, b'\r', b'\n', b':', b';'][rng.below(8)];
            }
            2 => {
                let i = rng.below(v.len() + 1);
                let n = rng.below(16);
                for _ in 0..n {
                    v.insert(i, rng.next() as u8);
                }
            }
            3 if !v.is_empty() => {
                let i = rng.below(v.len());
                let n = rng.below(v.len() - i + 1).min(32);
                v.drain(i..i + n);
            }
            4 if v.len() > 4 => {
                let i = rng.below(v.len() - 1);
                let j = rng.below(v.len() - 1);
                let n = rng.below(v.len() - i.max(j)).min(64);
                let chunk = v[i..i + n].to_vec();
                v.splice(j..j, chunk);
            }
            _ => v.truncate(rng.below(v.len() + 1)),
        }
    }
    v
}

fn run(name: &str, seeds: &[Vec<u8>], rounds: usize, f: impl Fn(&[u8])) {
    // JA4KE_FUZZ_SCALE=50 for a longer local run.
    let scale: usize = std::env::var("JA4KE_FUZZ_SCALE").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
    let rounds = rounds * scale;
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ name.len() as u64 ^ scale as u64);
    for seed in seeds {
        f(seed);
    }
    for i in 0..rounds {
        let input = if i % 4 == 0 || seeds.is_empty() {
            (0..rng.below(512)).map(|_| rng.next() as u8).collect()
        } else {
            let pick = rng.below(seeds.len());
            mutate(&mut rng, &seeds[pick])
        };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&input)));
        if r.is_err() {
            panic!("{name}: panicked on input {input:02x?}");
        }
    }
}

fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

#[test]
fn h1_response_parser() {
    let seeds: Vec<Vec<u8>> = [
        &b"\x00HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"[..],
        b"\x00HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-T: 1\r\n\r\n",
        b"\x00HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n",
        b"\x01HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n",
        b"\x00HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nuntil the end",
        b"\x00HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n\x81\x02hi",
    ]
    .iter()
    .map(|s| s.to_vec())
    .collect();
    run("h1", &seeds, 4000, fuzzing::h1_response);
}

#[test]
fn websocket_frame_reader() {
    let seeds: Vec<Vec<u8>> = vec![
        vec![0x00, 0x81, 0x02, b'h', b'i', 0x88, 0x02, 0x03, 0xe8],
        // RFC 7692 compressed "Hello", then a fragmented message with a ping.
        vec![0x01, 0xc1, 0x07, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x01, 0x03, b'H', b'e', b'l', 0x89, 0x00, 0x80, 0x02, b'l', b'o'],
        vec![0x00, 0x82, 0x7e, 0x00, 0x04, 1, 2, 3, 4],
        vec![0x00, 0x82, 0x7f, 0, 0, 0, 0, 0, 0, 0, 2, 9, 9],
    ];
    run("ws", &seeds, 4000, fuzzing::websocket_frames);
}

#[test]
fn content_decoder() {
    let mut gz = vec![0u8];
    gz.extend(gzip(b"ja4ke ja4ke ja4ke ja4ke"));
    let mut zst = vec![3u8];
    zst.extend(zstd::encode_all(&b"ja4ke ja4ke ja4ke"[..], 3).unwrap());
    let mut zlib = vec![1u8];
    {
        use std::io::Write;
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(b"ja4ke deflate").unwrap();
        zlib.extend(e.finish().unwrap());
    }
    run("decode", &[gz, zst, zlib], 6000, fuzzing::decode);
}

#[test]
fn client_hello_parser() {
    // A real ClientHello: what ja4ke sends for Chrome 159, captured off a socket.
    let profile = ja4ke_core::builtin_profile("chrome-159-windows").unwrap();
    let connector = ja4ke_client::TlsConnector::new(&profile, false).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let t = std::thread::spawn(move || {
        use std::io::Read;
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = vec![0u8; 4096];
        let n = sock.read(&mut buf).unwrap();
        buf.truncate(n);
        buf
    });
    let _ = connector.connect("example.com", std::net::TcpStream::connect(addr).unwrap());
    let record = t.join().unwrap();
    run("clienthello", &[record], 6000, |data| {
        if let Ok(Some(hs)) = extract_handshake(data) {
            if let Ok(hello) = ClientHello::parse_handshake(&hs) {
                let _ = hello.ja4().fingerprint();
                let meta = ja4ke_core::builtin_profile("chrome-baseline").unwrap().meta;
                let _ = Profile::from_client_hello(&hello, meta, false).to_toml();
            }
        }
    });
}

#[test]
fn profile_toml_round_trip() {
    let seeds: Vec<Vec<u8>> = ja4ke_core::builtin_profile_names()
        .iter()
        .map(|n| ja4ke_core::builtin_profile(n).unwrap().to_toml().into_bytes())
        .collect();
    run("profile", &seeds, 1500, |data| {
        let Ok(text) = std::str::from_utf8(data) else { return };
        if let Ok(p) = Profile::from_toml(text) {
            // What it writes, it reads back the same.
            let again = Profile::from_toml(&p.to_toml()).expect("own output parses");
            assert_eq!(p.to_toml(), again.to_toml());
        }
    });
}
