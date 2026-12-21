//! A tiny HTTP/2 server that records what the browser sends: its SETTINGS,
//! WINDOW_UPDATE and PRIORITY frames, and every request's headers in order.
//!
//! It answers just enough for the browser to load a page. That page's script
//! makes a `fetch()`, sets a cookie, makes a JSON `fetch()` POST and then
//! navigates to a second page, so the capture also shows where the browser puts
//! `cookie`, `referer`, `origin`, `content-type` and `content-length`.

use std::io::{self, ErrorKind, Read, Write};

use ja4ke_core::{Priority, PriorityFrame};

pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// Path the capture page fetches from script.
pub const FETCH_PROBE: &str = "/__ja4ke_fetch";
/// Path the capture page POSTs JSON to, after setting a cookie.
pub const POST_PROBE: &str = "/__ja4ke_post";
/// Page the script navigates to last (with referer and cookie).
pub const NEXT_PAGE: &str = "/__ja4ke_next";
/// WebSocket the page opens, to record the browser's WebSocket handshake.
pub const WS_PROBE: &str = "/__ja4ke_ws";

const DATA: u8 = 0x0;
const HEADERS: u8 = 0x1;
const PRIORITY: u8 = 0x2;
const RST_STREAM: u8 = 0x3;
const SETTINGS: u8 = 0x4;
const PING: u8 = 0x6;
const GOAWAY: u8 = 0x7;
const WINDOW_UPDATE: u8 = 0x8;
const CONTINUATION: u8 = 0x9;

const ACK: u8 = 0x1;
const END_STREAM: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const PADDED: u8 = 0x8;
const PRIORITY_FLAG: u8 = 0x20;

/// Placeholder for a random reserved ("GREASE") SETTINGS id, `0x?a?a`.
pub const GREASE_SETTING: u16 = 0x0a0a;

/// What the browser sent on the connection before its first request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnInfo {
    pub settings: Vec<(u16, u32)>,
    pub window_update: u32,
    pub priority_frames: Vec<PriorityFrame>,
    /// Frame types this server does not know (e.g. GREASE frames).
    pub unknown_frames: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    /// Page load: `sec-fetch-mode: navigate`.
    Navigate,
    /// Script `fetch()`: `sec-fetch-mode: cors` or `same-origin`.
    Fetch,
    /// The JSON `fetch()` POST, sent with a cookie.
    FetchPost,
    /// The script navigation to the second page, with referer and cookie.
    NavigateNext,
    /// Anything else (favicon, ...): answered, not used.
    Other,
}

#[derive(Debug, Clone)]
pub struct CapturedRequest {
    pub kind: RequestKind,
    pub path: String,
    /// Pseudo-headers (`:method`, ...) in the order sent.
    pub pseudo_order: Vec<String>,
    /// Regular headers in the order sent.
    pub headers: Vec<(String, String)>,
    pub priority: Option<Priority>,
    pub conn: ConnInfo,
}

impl CapturedRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, msg.into())
}

fn read_frame<S: Read>(io: &mut S) -> io::Result<(u8, u8, u32, Vec<u8>)> {
    let mut head = [0u8; 9];
    io.read_exact(&mut head)?;
    let len = (head[0] as usize) << 16 | (head[1] as usize) << 8 | head[2] as usize;
    if len > 1 << 20 {
        return Err(invalid("frame larger than 1 MiB"));
    }
    let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
    let mut payload = vec![0u8; len];
    io.read_exact(&mut payload)?;
    Ok((head[3], head[4], stream, payload))
}

fn write_frame<S: Write>(io: &mut S, kind: u8, flags: u8, stream: u32, payload: &[u8]) -> io::Result<()> {
    let len = payload.len() as u32;
    let mut frame = Vec::with_capacity(9 + payload.len());
    frame.extend_from_slice(&len.to_be_bytes()[1..]);
    frame.push(kind);
    frame.push(flags);
    frame.extend_from_slice(&stream.to_be_bytes());
    frame.extend_from_slice(payload);
    io.write_all(&frame)
}

fn parse_settings(payload: &[u8]) -> Vec<(u16, u32)> {
    payload
        .chunks_exact(6)
        .map(|c| {
            let id = u16::from_be_bytes([c[0], c[1]]);
            let id = if id & 0x0f0f == 0x0a0a { GREASE_SETTING } else { id };
            (id, u32::from_be_bytes([c[2], c[3], c[4], c[5]]))
        })
        .collect()
}

/// Reads the 5-byte priority block: exclusive bit + dependency, then weight - 1.
fn parse_priority(p: &[u8]) -> Priority {
    let dep = u32::from_be_bytes([p[0], p[1], p[2], p[3]]);
    Priority {
        exclusive: dep >> 31 == 1,
        depends_on: dep & 0x7fff_ffff,
        weight: p[4] as u16 + 1,
    }
}

/// Splits a HEADERS payload into its priority (if any) and header block fragment.
fn split_headers(flags: u8, payload: &[u8]) -> io::Result<(Option<Priority>, Vec<u8>)> {
    let mut p = payload;
    let mut pad = 0;
    if flags & PADDED != 0 {
        pad = *p.first().ok_or_else(|| invalid("empty padded HEADERS"))? as usize;
        p = &p[1..];
    }
    let priority = if flags & PRIORITY_FLAG != 0 {
        if p.len() < 5 {
            return Err(invalid("HEADERS priority block cut short"));
        }
        let prio = parse_priority(&p[..5]);
        p = &p[5..];
        Some(prio)
    } else {
        None
    };
    if pad > p.len() {
        return Err(invalid("HEADERS padding longer than frame"));
    }
    Ok((priority, p[..p.len() - pad].to_vec()))
}

/// The page the browser gets. Its script makes the other requests; on the
/// second page it only reports that the capture is done.
fn page(ja4: &str) -> String {
    format!(
        "<!doctype html><meta charset=utf-8><title>ja4ke capture</title>\
         <body style=\"font-family:system-ui;max-width:40em;margin:3em auto\">\
         <h1>ja4ke captured this browser</h1><p>JA4: <code>{ja4}</code></p>\
         <p id=s>Capturing fetch() headers&hellip;</p>\
         <script>(async()=>{{const s=document.getElementById('s');\
         if(location.pathname==='{NEXT_PAGE}'){{s.textContent='Done. You can close this tab.';return}}\
         await fetch('{FETCH_PROBE}');\
         document.cookie='ja4ke=1; path=/';\
         await new Promise(r=>{{try{{const w=new WebSocket('wss://'+location.host+'{WS_PROBE}',['ja4ke']);\
         w.onopen=()=>{{w.close();r()}};w.onerror=r;setTimeout(r,3000)}}catch(e){{r()}}}});\
         await fetch('{POST_PROBE}',{{method:'POST',headers:{{'content-type':'application/json'}},body:'{{\"ja4ke\":1}}'}});\
         location.href='{NEXT_PAGE}'}})()</script></body>"
    )
}

struct Server<'a, S> {
    io: &'a mut S,
    decoder: hpack::Decoder<'static>,
    encoder: hpack::Encoder<'static>,
    ja4: &'a str,
}

impl<S: Read + Write> Server<'_, S> {
    /// Ends the connection after the POST probe, so the browser opens a new
    /// one for the next page and shows how it resumes the TLS session.
    fn close(&mut self, last_stream: u32) -> io::Result<()> {
        let mut payload = last_stream.to_be_bytes().to_vec();
        payload.extend_from_slice(&0u32.to_be_bytes()); // NO_ERROR
        write_frame(self.io, GOAWAY, 0, 0, &payload)?;
        self.io.flush()
    }

    fn respond(&mut self, stream: u32, status: &str, content_type: &str, body: &[u8]) -> io::Result<()> {
        let length = body.len().to_string();
        let headers: Vec<(&[u8], &[u8])> = vec![
            (b":status", status.as_bytes()),
            (b"content-type", content_type.as_bytes()),
            (b"content-length", length.as_bytes()),
            (b"cache-control", b"no-store"),
        ];
        let block = self.encoder.encode(headers);
        if body.is_empty() {
            write_frame(self.io, HEADERS, END_HEADERS | END_STREAM, stream, &block)?;
        } else {
            write_frame(self.io, HEADERS, END_HEADERS, stream, &block)?;
            write_frame(self.io, DATA, END_STREAM, stream, body)?;
        }
        self.io.flush()
    }

    fn request(
        &mut self,
        stream: u32,
        priority: Option<Priority>,
        block: &[u8],
        conn: &ConnInfo,
    ) -> io::Result<CapturedRequest> {
        let fields = self
            .decoder
            .decode(block)
            .map_err(|e| invalid(format!("HPACK: {e:?}")))?;
        let mut pseudo_order = Vec::new();
        let mut headers = Vec::new();
        let mut path = String::new();
        for (name, value) in fields {
            let name = String::from_utf8_lossy(&name).into_owned();
            let value = String::from_utf8_lossy(&value).into_owned();
            if name.starts_with(':') {
                if name == ":path" {
                    path = value;
                }
                pseudo_order.push(name);
            } else {
                headers.push((name, value));
            }
        }
        let get = |name: &str| headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str());
        // Browsers without Fetch Metadata headers: tell page loads by `accept`.
        let navigate = match get("sec-fetch-mode") {
            Some(mode) => mode == "navigate",
            None => get("accept").is_some_and(|a| a.starts_with("text/html")),
        };
        let path_only = path.split('?').next().unwrap_or_default();
        let kind = match (navigate, path_only) {
            (true, NEXT_PAGE) => RequestKind::NavigateNext,
            (true, _) => RequestKind::Navigate,
            (false, FETCH_PROBE) => RequestKind::Fetch,
            (false, POST_PROBE) => RequestKind::FetchPost,
            _ => RequestKind::Other,
        };

        match kind {
            RequestKind::Navigate | RequestKind::NavigateNext => {
                let body = page(self.ja4);
                self.respond(stream, "200", "text/html; charset=utf-8", body.as_bytes())?
            }
            RequestKind::Fetch | RequestKind::FetchPost => self.respond(stream, "200", "text/plain", b"ok")?,
            RequestKind::Other => self.respond(stream, "404", "text/plain", b"")?,
        }
        Ok(CapturedRequest { kind, path, pseudo_order, headers, priority, conn: conn.clone() })
    }
}

/// Serves one HTTP/2 connection, calling `on_request` for every request after it
/// has been answered. Returns when the browser closes the connection.
pub fn serve<S: Read + Write>(
    io: &mut S,
    ja4: &str,
    mut on_request: impl FnMut(CapturedRequest),
) -> io::Result<()> {
    let mut preface = [0u8; 24];
    io.read_exact(&mut preface)?;
    if preface != PREFACE {
        return Err(invalid("not an HTTP/2 connection preface"));
    }
    write_frame(io, SETTINGS, 0, 0, &[])?;
    io.flush()?;

    let mut server = Server {
        io,
        decoder: hpack::Decoder::new(),
        encoder: hpack::Encoder::new(),
        ja4,
    };
    let mut conn = ConnInfo::default();
    let (mut seen_settings, mut seen_window_update) = (false, false);
    let mut pending: Option<(u32, Option<Priority>, Vec<u8>)> = None;

    loop {
        let (kind, flags, stream, payload) = match read_frame(server.io) {
            Ok(frame) => frame,
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        match kind {
            SETTINGS if flags & ACK == 0 => {
                if !seen_settings {
                    conn.settings = parse_settings(&payload);
                    seen_settings = true;
                }
                write_frame(server.io, SETTINGS, ACK, 0, &[])?;
                server.io.flush()?;
            }
            WINDOW_UPDATE if stream == 0 && !seen_window_update && payload.len() == 4 => {
                conn.window_update =
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff;
                seen_window_update = true;
            }
            PRIORITY if payload.len() == 5 => {
                let p = parse_priority(&payload);
                conn.priority_frames.push(PriorityFrame {
                    stream_id: stream,
                    weight: p.weight,
                    depends_on: p.depends_on,
                    exclusive: p.exclusive,
                });
            }
            PING if flags & ACK == 0 => {
                write_frame(server.io, PING, ACK, 0, &payload)?;
                server.io.flush()?;
            }
            GOAWAY => return Ok(()),
            HEADERS => {
                let (priority, block) = split_headers(flags, &payload)?;
                if flags & END_HEADERS != 0 {
                    let req = server.request(stream, priority, &block, &conn)?;
                    let last = req.kind == RequestKind::FetchPost;
                    on_request(req);
                    if last {
                        return server.close(stream);
                    }
                } else {
                    pending = Some((stream, priority, block));
                }
            }
            CONTINUATION => {
                let (s, priority, mut block) =
                    pending.take().ok_or_else(|| invalid("CONTINUATION without HEADERS"))?;
                block.extend_from_slice(&payload);
                if flags & END_HEADERS != 0 {
                    let req = server.request(s, priority, &block, &conn)?;
                    let last = req.kind == RequestKind::FetchPost;
                    on_request(req);
                    if last {
                        return server.close(s);
                    }
                } else {
                    pending = Some((s, priority, block));
                }
            }
            SETTINGS | WINDOW_UPDATE | PRIORITY | PING | DATA | RST_STREAM => {}
            other => {
                if !conn.unknown_frames.contains(&other) {
                    conn.unknown_frames.push(other);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// In-memory connection: reads what the "browser" sent, collects the replies.
    struct Duplex {
        input: io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        write_frame(&mut out, kind, flags, stream, payload).unwrap();
        out
    }

    fn chrome_like_connection() -> Vec<u8> {
        let mut enc = hpack::Encoder::new();
        let mut c = PREFACE.to_vec();
        // HEADER_TABLE_SIZE, ENABLE_PUSH, INITIAL_WINDOW_SIZE, MAX_HEADER_LIST_SIZE, GREASE
        let mut settings = Vec::new();
        for (id, v) in [(1u16, 65536u32), (2, 0), (4, 6291456), (6, 262144), (0x3a5a, 7)] {
            settings.extend(id.to_be_bytes());
            settings.extend(v.to_be_bytes());
        }
        c.extend(frame(SETTINGS, 0, 0, &settings));
        c.extend(frame(WINDOW_UPDATE, 0, 0, &15663105u32.to_be_bytes()));
        c.extend(frame(0xb, 0, 0, b"grease"));

        let nav: Vec<(&[u8], &[u8])> = vec![
            (b":method", b"GET"),
            (b":authority", b"localhost:8443"),
            (b":scheme", b"https"),
            (b":path", b"/"),
            (b"sec-ch-ua-mobile", b"?0"),
            (b"user-agent", b"Mozilla/5.0 Test"),
            (b"sec-fetch-mode", b"navigate"),
        ];
        // Priority block: exclusive, depends on 0, weight 255 (= 256).
        let mut payload = vec![0x80, 0, 0, 0, 255];
        let block = enc.encode(nav);
        // Split the header block over HEADERS + CONTINUATION.
        payload.extend(&block[..4]);
        c.extend(frame(HEADERS, END_STREAM | PRIORITY_FLAG, 1, &payload));
        c.extend(frame(CONTINUATION, END_HEADERS, 1, &block[4..]));

        let fetch: Vec<(&[u8], &[u8])> = vec![
            (b":method", b"GET"),
            (b":authority", b"localhost:8443"),
            (b":scheme", b"https"),
            (b":path", FETCH_PROBE.as_bytes()),
            (b"accept", b"*/*"),
            (b"sec-fetch-mode", b"cors"),
        ];
        c.extend(frame(HEADERS, END_STREAM | END_HEADERS, 3, &enc.encode(fetch)));
        c.extend(frame(PRIORITY, 0, 5, &[0, 0, 0, 3, 100]));
        c
    }

    #[test]
    fn records_frames_and_requests() {
        let mut io = Duplex { input: io::Cursor::new(chrome_like_connection()), output: Vec::new() };
        let mut requests = Vec::new();
        serve(&mut io, "t13d_test", |r| requests.push(r)).unwrap();

        assert_eq!(requests.len(), 2);
        let nav = &requests[0];
        assert_eq!(nav.kind, RequestKind::Navigate);
        assert_eq!(nav.pseudo_order, [":method", ":authority", ":scheme", ":path"]);
        assert_eq!(nav.header("user-agent"), Some("Mozilla/5.0 Test"));
        assert_eq!(nav.priority, Some(Priority { weight: 256, depends_on: 0, exclusive: true }));
        assert_eq!(
            nav.conn.settings,
            [(1, 65536), (2, 0), (4, 6291456), (6, 262144), (GREASE_SETTING, 7)]
        );
        assert_eq!(nav.conn.window_update, 15663105);
        assert_eq!(nav.conn.unknown_frames, [0xb]);

        let fetch = &requests[1];
        assert_eq!(fetch.kind, RequestKind::Fetch);
        assert_eq!(fetch.path, FETCH_PROBE);
        assert_eq!(fetch.priority, None);

        // Replies: our SETTINGS, SETTINGS ACK, then a page with the JA4 and fetch().
        let out = &io.output;
        assert_eq!(&out[..9], &[0, 0, 0, SETTINGS, 0, 0, 0, 0, 0]);
        let text = String::from_utf8_lossy(out);
        assert!(text.contains("t13d_test") && text.contains(FETCH_PROBE));
    }

    #[test]
    fn rejects_non_http2() {
        let mut io = Duplex { input: io::Cursor::new(b"GET / HTTP/1.1\r\n\r\n".repeat(2)), output: Vec::new() };
        let err = serve(&mut io, "", |_| {}).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }
}
