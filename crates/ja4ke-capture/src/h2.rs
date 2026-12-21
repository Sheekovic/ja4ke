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
    /// `--serve`: the visitor this request belongs to (the page's `?t=`).
    pub token: Option<String>,
    /// `--serve`: the token was made for this request, a new visitor's page load.
    pub minted: bool,
}

impl CapturedRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    /// A query parameter of the path, percent-decoded.
    pub fn query(&self, name: &str) -> Option<String> {
        query_param(&self.path, name)
    }
}

/// A query parameter of `path`, percent-decoded (`+` is a space).
pub fn query_param(path: &str, name: &str) -> Option<String> {
    let (_, query) = path.split_once('?')?;
    let value = query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (k == name).then_some(v)
    })?;
    let bytes = value.as_bytes();
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() && hex(bytes[i + 1]).is_some() && hex(bytes[i + 2]).is_some() => {
                out.push(hex(bytes[i + 1]).unwrap_or(0) << 4 | hex(bytes[i + 2]).unwrap_or(0));
                i += 3;
                continue;
            }
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// A visitor token: 32 lower-case hex digits.
pub fn is_token(t: &str) -> bool {
    t.len() == 32 && t.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A new random visitor token.
pub fn new_token() -> String {
    let mut bytes = [0u8; 16];
    // Only its random number generator is used.
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut bytes)
        .expect("the system's random number generator failed");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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
/// second page it only reports that the capture is done. With a visitor
/// `token` (`--serve`), every request carries it, and the POST also reports
/// `navigator.maxTouchPoints` (an iPad says it is a Mac) and the browser's
/// full version, which no request header has. With `h3`, the second page,
/// whose response announces HTTP/3 (Alt-Svc), then fetches until a fetch
/// comes over HTTP/3, fetches once more on a new (resumed) connection and
/// loads one last page over it.
pub fn page(ja4: &str, token: Option<&str>, h3: bool) -> String {
    use crate::quic::{H3_PAGE, PROBE as H3_PROBE, RESUME as H3_RESUME};
    let (title, note, done) = match token {
        Some(_) => (
            "Thank you for helping ja4ke",
            "<p>Only this browser's fingerprint is kept: its TLS ClientHello, HTTP/2 \
             and HTTP/3 settings and header order. Not your IP address, not cookies, \
             nothing about you.</p>",
            // In a '...' JavaScript string: no straight apostrophe.
            "Done, thank you! This browser\u{2019}s fingerprint was recorded. You can close this tab.",
        ),
        None => ("ja4ke captured this browser", "", "Done. You can close this tab."),
    };
    let token = token.unwrap_or_default();
    let ja4 = if ja4.is_empty() { String::new() } else { format!("<p>JA4: <code>{ja4}</code></p>") };
    format!(
        "<!doctype html><meta charset=utf-8><meta name=viewport content=\"width=device-width\">\
         <title>ja4ke capture</title>\
         <body style=\"font-family:system-ui;max-width:40em;margin:3em auto;padding:0 1em\">\
         <h1>{title}</h1>{ja4}{note}\
         <p id=s>Capturing fetch() headers&hellip;</p>\
         <script>(async()=>{{const s=document.getElementById('s');\
         const T='{token}',H={h3},q=T?'?t='+T:'';\
         if(location.pathname==='{H3_PAGE}'){{s.textContent='{done}';return}}\
         if(location.pathname==='{NEXT_PAGE}'){{\
         if(H){{s.textContent='Capturing HTTP/3...';\
         const P={{method:'POST',headers:{{'content-type':'application/json'}},body:'{{}}'}};let p='';\
         for(let i=0;i<15&&p!=='h3';i++){{try{{p=await(await fetch('{H3_PROBE}'+q,P)).text()}}catch(e){{}}\
         if(p!=='h3')await new Promise(r=>setTimeout(r,800))}}\
         if(p==='h3'){{await new Promise(r=>setTimeout(r,700));try{{await fetch('{H3_RESUME}'+q)}}catch(e){{}}\
         location.href='{H3_PAGE}'+q;return}}}}\
         s.textContent='{done}';return}}\
         await fetch('{FETCH_PROBE}'+q);\
         document.cookie='ja4ke=1; path=/';\
         await new Promise(r=>{{try{{const w=new WebSocket('wss://'+location.host+'{WS_PROBE}'+q,['ja4ke']);\
         w.onopen=()=>{{w.close();r()}};w.onerror=r;setTimeout(r,3000)}}catch(e){{r()}}}});\
         let x='';if(T){{x='&tp='+(navigator.maxTouchPoints||0);\
         try{{const u=navigator.userAgentData;if(u){{const h=await u.getHighEntropyValues(['fullVersionList']);\
         x+='&v='+encodeURIComponent(h.fullVersionList.map(b=>b.brand+' '+b.version).join(', '))}}}}catch(e){{}}}}\
         await fetch('{POST_PROBE}'+q+x,{{method:'POST',headers:{{'content-type':'application/json'}},body:'{{\"ja4ke\":1}}'}});\
         location.href='{NEXT_PAGE}'+q}})()</script></body>"
    )
}

/// One of the page's HTTP/3 fetches (`--serve`), here over HTTP/2.
fn is_h3_fetch(path: &str) -> bool {
    let p = path.split('?').next().unwrap_or_default();
    p == crate::quic::PROBE || p == crate::quic::RESUME
}

struct Server<'a, S> {
    io: &'a mut S,
    decoder: hpack::Decoder<'static>,
    encoder: hpack::Encoder<'static>,
    ja4: &'a str,
    /// `--serve`: give each new visitor's page load a token.
    mint: bool,
    /// `--serve` with HTTP/3: the Alt-Svc value announcing it.
    alt_svc: Option<String>,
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

    /// With `announce`, the response says HTTP/3 is there (Alt-Svc).
    fn respond(&mut self, stream: u32, status: &str, content_type: &str, body: &[u8], announce: bool) -> io::Result<()> {
        let length = body.len().to_string();
        let mut headers: Vec<(&[u8], &[u8])> = vec![
            (b":status", status.as_bytes()),
            (b"content-type", content_type.as_bytes()),
            (b"content-length", length.as_bytes()),
            (b"cache-control", b"no-store"),
        ];
        let alt_svc = self.alt_svc.clone().filter(|_| announce);
        if let Some(v) = &alt_svc {
            headers.push((b"alt-svc", v.as_bytes()));
        }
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

        let mut token = query_param(&path, "t").filter(|t| is_token(t));
        let minted = self.mint && token.is_none() && kind == RequestKind::Navigate;
        if minted {
            token = Some(new_token());
        }
        // HTTP/3 is announced only once the TCP part is in (the second
        // page), so the browser does not move to it before.
        match kind {
            RequestKind::Navigate | RequestKind::NavigateNext => {
                let shown = if self.mint { token.as_deref() } else { None };
                let body = page(self.ja4, shown, self.alt_svc.is_some());
                let announce = kind == RequestKind::NavigateNext;
                self.respond(stream, "200", "text/html; charset=utf-8", body.as_bytes(), announce)?
            }
            RequestKind::Fetch | RequestKind::FetchPost => self.respond(stream, "200", "text/plain", b"ok", false)?,
            // Not over HTTP/3 yet: say so, and announce it again.
            RequestKind::Other if self.alt_svc.is_some() && is_h3_fetch(&path) => {
                self.respond(stream, "200", "text/plain", b"h2", true)?
            }
            RequestKind::Other => self.respond(stream, "404", "text/plain", b"", false)?,
        }
        Ok(CapturedRequest { kind, path, pseudo_order, headers, priority, conn: conn.clone(), token, minted })
    }
}

/// Serves one HTTP/2 connection, calling `on_request` for every request after it
/// has been answered. Returns when the browser closes the connection.
/// With `mint` (`--serve`), a page load without a visitor token gets a new one.
/// With `alt_svc`, the second page announces HTTP/3, and the page's HTTP/3
/// fetches that still come here end the connection, so the next one is new
/// and may be HTTP/3.
pub fn serve<S: Read + Write>(
    io: &mut S,
    ja4: &str,
    mint: bool,
    alt_svc: Option<String>,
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
        mint,
        alt_svc,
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
                    let last = req.kind == RequestKind::FetchPost
                        || server.alt_svc.is_some() && is_h3_fetch(&req.path);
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
                    let last = req.kind == RequestKind::FetchPost
                        || server.alt_svc.is_some() && is_h3_fetch(&req.path);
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
        serve(&mut io, "t13d_test", false, None, |r| requests.push(r)).unwrap();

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
    fn serve_mode_gives_a_new_visitor_a_token() {
        let mut io = Duplex { input: io::Cursor::new(chrome_like_connection()), output: Vec::new() };
        let mut requests = Vec::new();
        serve(&mut io, "t13d_test", true, None, |r| requests.push(r)).unwrap();
        let token = requests[0].token.clone().unwrap();
        assert!(requests[0].minted && is_token(&token));
        // The page hands it to its script; the fetch() here was sent without it.
        assert!(String::from_utf8_lossy(&io.output).contains(&format!("const T='{token}'")));
        assert_eq!((requests[1].token.as_deref(), requests[1].minted), (None, false));
    }

    #[test]
    fn the_done_text_does_not_break_the_script() {
        for token in [None, Some("0123456789abcdef0123456789abcdef")] {
            let html = page("t13d", token, token.is_some());
            let start = html.find("s.textContent='").unwrap() + "s.textContent='".len();
            let text = &html[start..start + html[start..].find("';return").unwrap()];
            assert!(!text.contains('\'') && !text.contains('\\'), "{text}");
        }
    }

    #[test]
    fn reads_query_parameters() {
        let path = "/__ja4ke_post?t=0123456789abcdef0123456789abcdef&tp=5&v=Google%20Chrome%20159.0.1%2C+x";
        assert_eq!(query_param(path, "tp").as_deref(), Some("5"));
        assert_eq!(query_param(path, "v").as_deref(), Some("Google Chrome 159.0.1, x"));
        assert!(is_token(&query_param(path, "t").unwrap()));
        assert_eq!(query_param(path, "x"), None);
        assert_eq!(query_param("/a?v=%zz%4", "v").as_deref(), Some("%zz%4"));
        assert!(!is_token("0123") && !is_token(&"G".repeat(32)));
    }

    #[test]
    fn rejects_non_http2() {
        let mut io = Duplex { input: io::Cursor::new(b"GET / HTTP/1.1\r\n\r\n".repeat(2)), output: Vec::new() };
        let err = serve(&mut io, "", false, None, |_| {}).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }
}
