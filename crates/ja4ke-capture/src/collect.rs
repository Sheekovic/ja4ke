//! One browser's capture: the ClientHellos, requests and WebSocket handshake
//! it sent, and the profile they make. The one-browser mode feeds a single
//! `Collector`; `--serve` keeps one per visitor.

use std::path::Path;

use ja4ke_core::clienthello::ClientHello;
use ja4ke_core::profile::Meta;
use ja4ke_core::{grease, HeaderProfile, Http2Profile, Profile};

use crate::h2::{CapturedRequest, RequestKind};
use crate::ws;

/// Headers whose values depend on the page, the cookies or a reload, so a
/// profile must not copy them.
pub const PER_REQUEST_HEADERS: &[&str] = &[
    "cookie",
    "referer",
    "origin",
    "cache-control",
    "pragma",
    "if-none-match",
    "if-modified-since",
];

fn clean_headers(headers: &[(String, String)], dropped: &mut Vec<String>) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(name, _)| {
            let drop = PER_REQUEST_HEADERS.contains(&name.as_str());
            if drop {
                dropped.push(name.clone());
            }
            !drop
        })
        .cloned()
        .collect()
}

#[derive(Default)]
pub struct Collector {
    /// Print what arrives and how the profile is made (the one-browser mode).
    pub verbose: bool,
    pub hellos: Vec<ClientHello>,
    pub navigate: Option<CapturedRequest>,
    pub fetch: Option<CapturedRequest>,
    pub fetch_post: Option<CapturedRequest>,
    pub navigate_next: Option<CapturedRequest>,
    resumption: Option<ja4ke_core::Resumption>,
    websocket: Option<(Vec<String>, String, ws::WsRequest)>,
    ws_hello: Option<ClientHello>,
}

macro_rules! say {
    ($self:ident, $($arg:tt)*) => {
        if $self.verbose {
            eprintln!($($arg)*);
        }
    };
}

impl Collector {
    pub fn new(verbose: bool) -> Self {
        Collector { verbose, ..Default::default() }
    }

    /// A ClientHello with SNI. One with other ALPN than the first is taken
    /// for the page's WebSocket; a resumed one shows how sessions resume.
    pub fn hello(&mut self, hello: ClientHello) {
        if !self.hellos.is_empty() && hello.alpn() != self.hellos[0].alpn() {
            say!(self, "connection with ALPN {:?} (WebSocket?): ja4={}", hello.alpn(), hello.ja4().fingerprint());
            self.ws_hello.get_or_insert(hello);
        } else if hello.extension(0x0029).is_some() {
            self.resumed(hello);
        } else {
            say!(
                self,
                "sample {}: sni={} ja4={}",
                self.hellos.len() + 1,
                hello.server_name().unwrap_or_else(|| "-".into()),
                hello.ja4().fingerprint()
            );
            self.hellos.push(hello);
        }
    }

    /// The hello of the connection that carried the page's WebSocket.
    pub fn websocket_hello(&mut self, hello: ClientHello) {
        self.ws_hello.get_or_insert(hello);
    }

    /// A resumed session (pre_shared_key): reported, not used for the
    /// profile, which describes a fresh connection.
    fn resumed(&mut self, hello: ClientHello) {
        let fresh: Vec<u16> = self.hellos.first().map(|h| grease::strip(&h.extension_ids())).unwrap_or_default();
        let ids = grease::strip(&hello.extension_ids());
        let added: Vec<String> = ids.iter().filter(|e| !fresh.contains(e)).map(|e| format!("{e:#06x}")).collect();
        let removed: Vec<String> = fresh.iter().filter(|e| !ids.contains(e)).map(|e| format!("{e:#06x}")).collect();
        self.resumption.get_or_insert(ja4ke_core::Resumption {
            early_data: ids.contains(&0x002a),
            drops_session_ticket: fresh.contains(&0x0023) && !ids.contains(&0x0023),
            extensions: grease::normalize(&hello.extension_ids()),
        });
        say!(
            self,
            "resumed session: ja4={} added=[{}] removed=[{}]\n  order: {}",
            hello.ja4().fingerprint(),
            added.join(","),
            removed.join(","),
            ids.iter().map(|e| format!("{e:04x}")).collect::<Vec<_>>().join(" ")
        );
    }

    pub fn websocket(&mut self, alpn: Vec<String>, ja4: String, request: ws::WsRequest) {
        say!(
            self,
            "captured the WebSocket handshake: {} headers, its connection offered ALPN {alpn:?}",
            request.headers.len()
        );
        self.websocket.get_or_insert((alpn, ja4, request));
    }

    pub fn request(&mut self, req: CapturedRequest) {
        match req.kind {
            RequestKind::Navigate if self.navigate.is_none() => {
                say!(
                    self,
                    "captured the page load: {} headers, sec-fetch-site={}",
                    req.headers.len(),
                    req.header("sec-fetch-site").unwrap_or("-")
                );
                self.navigate = Some(req);
            }
            RequestKind::Fetch if self.fetch.is_none() => {
                say!(self, "captured the fetch() request to {}: {} headers", req.path, req.headers.len());
                self.fetch = Some(req);
            }
            RequestKind::FetchPost if self.fetch_post.is_none() => {
                say!(self, "captured the fetch() POST: {} headers", req.headers.len());
                self.fetch_post = Some(req);
            }
            RequestKind::NavigateNext if self.navigate_next.is_none() => {
                say!(self, "captured the second page load: {} headers", req.headers.len());
                self.navigate_next = Some(req);
            }
            _ => {}
        }
    }

    /// Enough for a profile: a hello, the page load and the fetch().
    pub fn has_essentials(&self) -> bool {
        self.navigate.is_some() && self.fetch.is_some() && !self.hellos.is_empty()
    }

    /// Everything the page sends, the two header-order probes included.
    pub fn is_complete(&self) -> bool {
        self.has_essentials() && self.fetch_post.is_some() && self.navigate_next.is_some()
    }

    /// The profile. `meta` names it (its argument is a suffix for variants);
    /// with `variants_out`, other hellos the browser sent are saved next to it.
    /// `given_user_agent` is checked against the one the browser sent.
    pub fn build(
        &self,
        meta: &dyn Fn(&str) -> Meta,
        variants_out: Option<&Path>,
        given_user_agent: Option<&str>,
    ) -> Result<Profile, Box<dyn std::error::Error>> {
        let hellos = &self.hellos;
        if hellos.is_empty() {
            return Err("no ClientHello from the browser".into());
        }
        // Group samples by JA4. The most common one becomes the profile; the others
        // are explained and kept next to it, since a browser can vary per connection.
        let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
        for (i, h) in hellos.iter().enumerate() {
            let ja4 = h.ja4().fingerprint();
            match groups.iter_mut().find(|(j, _)| *j == ja4) {
                Some((_, members)) => members.push(i),
                None => groups.push((ja4, vec![i])),
            }
        }
        // Stable sort: on a tie the earliest variant wins.
        groups.sort_by_key(|(_, members)| std::cmp::Reverse(members.len()));
        let main_hello = &hellos[groups[0].1[0]];

        let order_varies = |idx: &[usize]| -> bool {
            let orders: Vec<Vec<u16>> = idx.iter().map(|&i| grease::normalize(&hellos[i].extension_ids())).collect();
            orders.windows(2).any(|w| w[0] != w[1])
        };
        let permute = order_varies(&groups[0].1);
        if groups[0].1.len() >= 2 {
            say!(self, "extension order: {}", if permute { "shuffled per connection" } else { "fixed" });
        } else {
            say!(
                self,
                "warning: only one ClientHello, so extension shuffling could not be checked. \
                 Run with --tls-only --samples 3 to check it."
            );
        }

        if groups.len() > 1 {
            say!(
                self,
                "\nThe browser sent {} different hellos. Using the most common one ({} of {} samples):",
                groups.len(),
                groups[0].1.len(),
                hellos.len()
            );
            say!(self, "  {}", groups[0].0);
            for (n, (ja4, members)) in groups.iter().enumerate().skip(1) {
                let samples: Vec<String> = members.iter().map(|i| (i + 1).to_string()).collect();
                say!(self, "variant {n} (sample {}): {ja4}", samples.join(", "));
                for line in describe_diff(main_hello, &hellos[members[0]]) {
                    say!(self, "    {line}");
                }
                if let Some(out) = variants_out {
                    let path = variant_path(out, n);
                    let p = Profile::from_client_hello(&hellos[members[0]], meta(&format!("-variant-{n}")), permute);
                    std::fs::write(&path, p.to_toml())?;
                    say!(self, "    saved as {}", path.display());
                }
            }
        }

        // With one fresh hello, a resumed one in another order still shows the shuffle.
        let permute = permute
            || self.resumption.as_ref().is_some_and(|r| {
                let fresh = grease::strip(&main_hello.extension_ids());
                let resumed: Vec<u16> =
                    grease::strip(&r.extensions).into_iter().filter(|e| fresh.contains(e)).collect();
                let fresh: Vec<u16> = fresh.into_iter().filter(|e| resumed.contains(e)).collect();
                let varies = fresh != resumed;
                if varies && groups[0].1.len() < 2 {
                    say!(self, "extension order: shuffled (the resumed hello came in another order)");
                }
                varies
            });
        let mut profile = Profile::from_client_hello(main_hello, meta(""), permute);
        profile.tls.resumption = self.resumption.clone().map(|mut r| {
            if profile.tls.permute_extensions {
                // Shuffled: the order seen once means nothing.
                r.extensions.clear();
            }
            r
        });
        if let Some(h) = &self.ws_hello {
            say!(self, "WebSocket connection hello vs the page's:");
            for line in describe_diff(main_hello, h) {
                say!(self, "    {line}");
            }
            if h.extension(0x0029).is_some() {
                say!(self, "    (it resumed the session)");
            }
        }
        if let Some((alpn, ja4, request)) = &self.websocket {
            let page_alpn = main_hello.alpn();
            if ja4.split('_').nth(1) != profile.ja4().fingerprint().split('_').nth(1) {
                say!(self, "note: the WebSocket connection's ciphers differ from the page's ({ja4})");
            }
            let (drop_extensions, early_data) = match &self.ws_hello {
                Some(h) => {
                    let ws_ids = grease::strip(&h.extension_ids());
                    let resumed = h.extension(0x0029).is_some();
                    let ticket_dropped_by_resumption =
                        resumed && profile.tls.resumption.as_ref().is_some_and(|r| r.drops_session_ticket);
                    let dropped = grease::strip(&main_hello.extension_ids())
                        .into_iter()
                        .filter(|e| !ws_ids.contains(e))
                        .filter(|e| !(*e == 0x0023 && ticket_dropped_by_resumption))
                        .collect();
                    (dropped, ws_ids.contains(&0x002a))
                }
                None => (Vec::new(), false),
            };
            profile.websocket = Some(ja4ke_core::WebSocketProfile {
                alpn: if *alpn == page_alpn { Vec::new() } else { alpn.clone() },
                drop_extensions,
                early_data,
                headers: request
                    .headers
                    .iter()
                    .map(|(n, v)| {
                        // Values that change per request are stored as placeholders.
                        let v = match n.to_ascii_lowercase().as_str() {
                            "host" => "{host}".to_string(),
                            "origin" => "{origin}".to_string(),
                            "cookie" => "{cookie}".to_string(),
                            "sec-websocket-key" => "{key}".to_string(),
                            // Set from the profile and session, not this capture
                            // (a headless browser says HeadlessChrome).
                            "user-agent" => "{user-agent}".to_string(),
                            "accept-language" => "{accept-language}".to_string(),
                            "sec-fetch-site" => "{sec-fetch-site}".to_string(),
                            // The page asks for one subprotocol; left out when
                            // none is requested.
                            "sec-websocket-protocol" => "{protocols}".to_string(),
                            _ => v.clone(),
                        };
                        (n.clone(), v)
                    })
                    .collect(),
            });
        }
        if let Some(nav) = &self.navigate {
            let mut dropped = Vec::new();
            let navigate_headers = clean_headers(&nav.headers, &mut dropped);
            let fetch_headers =
                self.fetch.as_ref().map(|f| clean_headers(&f.headers, &mut dropped)).unwrap_or_default();
            dropped.sort();
            dropped.dedup();
            if !dropped.is_empty() {
                say!(self, "left out headers that depend on the page or a reload: {}", dropped.join(", "));
            }
            if let Some(ua) = nav.header("user-agent") {
                if given_user_agent.is_some_and(|given| given != ua) {
                    say!(self, "warning: --user-agent differs from what the browser sent; using the browser's");
                }
                profile.meta.user_agent = Some(ua.to_string());
            }
            if !nav.conn.unknown_frames.is_empty() {
                say!(
                    self,
                    "note: the browser also sent HTTP/2 frame types {:?} (GREASE?); not stored yet",
                    nav.conn.unknown_frames
                );
            }
            profile.http2 = Some(Http2Profile {
                settings: nav.conn.settings.clone(),
                window_update: nav.conn.window_update,
                pseudo_header_order: nav.pseudo_order.clone(),
                headers_priority: nav.priority,
                priority_frames: nav.conn.priority_frames.clone(),
            });
            let order = |r: &Option<CapturedRequest>| -> Vec<String> {
                r.as_ref().map(|r| r.headers.iter().map(|(n, _)| n.clone()).collect()).unwrap_or_default()
            };
            profile.headers = Some(HeaderProfile {
                navigate: navigate_headers,
                fetch: fetch_headers,
                navigate_order: order(&self.navigate_next),
                fetch_order: order(&self.fetch_post),
            });
            profile.meta.notes = Some("TLS, HTTP/2 and headers captured with ja4ke-capture.".into());
            say!(self, "http2 (akamai): {}", profile.akamai_h2().unwrap_or_default());
        }
        Ok(profile)
    }
}

pub fn variant_path(out: &Path, n: usize) -> std::path::PathBuf {
    let stem = out.file_stem().and_then(|s| s.to_str()).unwrap_or("profile");
    out.with_file_name(format!("{stem}.variant-{n}.toml"))
}

fn ext_name(id: u16) -> &'static str {
    match id {
        0x0000 => "server_name",
        0x0005 => "status_request",
        0x000a => "supported_groups",
        0x000b => "ec_point_formats",
        0x000d => "signature_algorithms",
        0x0010 => "alpn",
        0x0012 => "signed_certificate_timestamp",
        0x0015 => "padding",
        0x0017 => "extended_master_secret",
        0x001b => "compress_certificate",
        0x001c => "record_size_limit",
        0x0022 => "delegated_credentials",
        0x0023 => "session_ticket",
        0x0029 => "pre_shared_key",
        0x002a => "early_data",
        0x002b => "supported_versions",
        0x002d => "psk_key_exchange_modes",
        0x0033 => "key_share",
        0x4469 => "application_settings (old)",
        0x44cd => "application_settings",
        0xca34 => "trust_anchors (experimental)",
        0xfe0d => "encrypted_client_hello",
        0xff01 => "renegotiation_info",
        _ => "unknown",
    }
}

pub fn hex_list(values: &[u16]) -> String {
    values.iter().map(|v| format!("{v:#06x}")).collect::<Vec<_>>().join(", ")
}

/// What `other` does differently from `main`, one line per difference.
pub fn describe_diff(main: &ClientHello, other: &ClientHello) -> Vec<String> {
    let mut lines = Vec::new();
    let a = grease::strip(&main.extension_ids());
    let b = grease::strip(&other.extension_ids());
    for id in b.iter().filter(|id| !a.contains(id)) {
        lines.push(format!("+ extension {id:#06x} {}", ext_name(*id)));
    }
    for id in a.iter().filter(|id| !b.contains(id)) {
        lines.push(format!("- extension {id:#06x} {}", ext_name(*id)));
    }
    let lists: [(&str, Vec<u16>, Vec<u16>); 5] = [
        ("cipher_suites", main.cipher_suites.clone(), other.cipher_suites.clone()),
        ("signature_algorithms", main.signature_algorithms(), other.signature_algorithms()),
        ("supported_groups", main.supported_groups(), other.supported_groups()),
        ("key_share_groups", main.key_share_groups(), other.key_share_groups()),
        ("supported_versions", main.supported_versions(), other.supported_versions()),
    ];
    for (name, x, y) in lists {
        let (x, y) = (grease::strip(&x), grease::strip(&y));
        if x != y {
            lines.push(format!("{name}: [{}] instead of [{}]", hex_list(&y), hex_list(&x)));
        }
    }
    if main.alpn() != other.alpn() {
        lines.push(format!("alpn: {:?} instead of {:?}", other.alpn(), main.alpn()));
    }
    if lines.is_empty() {
        lines.push("same values; only the extension order differs".into());
    }
    lines
}
