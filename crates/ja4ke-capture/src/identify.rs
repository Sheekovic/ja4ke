//! Names a captured browser from what it sent: `sec-ch-ua` brands (Chromium
//! browsers), the User-Agent (Firefox, Safari, browsers on iOS), and for an
//! iPad, which says it is a Mac, the page's `navigator.maxTouchPoints`.

/// What a capture is named after: `{browser}-{version}-{platform}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub browser: String,
    /// The major version.
    pub version: String,
    pub platform: String,
}

impl Identity {
    pub fn name(&self) -> String {
        format!("{}-{}-{}", self.browser, self.version, self.platform)
    }
}

/// The parts of `sec-ch-ua`, e.g. `"Google Chrome";v="159", "Chromium";v="159"`.
fn brands(sec_ch_ua: &str) -> Vec<(String, String)> {
    sec_ch_ua
        .split(',')
        .filter_map(|part| {
            let (brand, version) = part.split_once(";v=")?;
            Some((brand.trim().trim_matches('"').to_string(), version.trim().trim_matches('"').to_string()))
        })
        .collect()
}

/// The brand's short name: `Google Chrome` is chrome, `Microsoft Edge` edge,
/// any other is lower-cased with spaces dropped (`Brave`, `Opera`, `Yandex`...).
fn brand_name(brand: &str) -> String {
    match brand {
        "Google Chrome" => "chrome".into(),
        "Microsoft Edge" => "edge".into(),
        "Samsung Internet" | "Samsung Browser" => "samsung".into(),
        "YaBrowser" => "yandex".into(),
        other => other.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase(),
    }
}

/// The digits after `token` in the User-Agent, up to the first dot.
fn ua_version(ua: &str, token: &str) -> Option<String> {
    let at = ua.find(token)? + token.len();
    let major: String = ua[at..].chars().take_while(char::is_ascii_digit).collect();
    (!major.is_empty()).then_some(major)
}

pub fn platform(ua: &str, touch_points: Option<u32>) -> &'static str {
    if ua.contains("iPhone") || ua.contains("iPod") {
        "ios"
    } else if ua.contains("iPad") || ua.contains("Macintosh") && touch_points.is_some_and(|n| n > 1) {
        // iPadOS Safari asks for desktop pages: its User-Agent says Macintosh.
        "ipados"
    } else if ua.contains("Android") {
        "android"
    } else if ua.contains("Windows") {
        "windows"
    } else if ua.contains("Macintosh") {
        "macos"
    } else if ua.contains("CrOS") {
        "chromeos"
    } else if ua.contains("Linux") || ua.contains("X11") {
        "linux"
    } else {
        "unknown"
    }
}

/// Names the browser. `sec_ch_ua` is the page load's header (Chromium only);
/// `touch_points` the page's `navigator.maxTouchPoints`, if it reported it.
pub fn identify(user_agent: &str, sec_ch_ua: Option<&str>, touch_points: Option<u32>) -> Identity {
    let platform = platform(user_agent, touch_points).to_string();
    let id = |browser: &str, version: Option<String>| Identity {
        browser: browser.to_string(),
        version: version.unwrap_or_else(|| "unknown".into()),
        platform: platform.clone(),
    };
    // Browsers on iOS all use WebKit and name themselves in the User-Agent.
    for (token, browser) in [("CriOS/", "chrome"), ("FxiOS/", "firefox"), ("EdgiOS/", "edge"), ("OPT/", "opera")] {
        if let Some(v) = ua_version(user_agent, token) {
            return id(browser, Some(v));
        }
    }
    if let Some(header) = sec_ch_ua {
        // The browser's own brand: not Chromium and not the GREASE brand
        // ("Not/A)Brand", "Not-A.Brand", ...).
        let all = brands(header);
        let own = all.iter().find(|(b, _)| b != "Chromium" && !b.contains("Brand"));
        if let Some((brand, version)) = own {
            let major = version.split('.').next().unwrap_or(version);
            return id(&brand_name(brand), Some(major.to_string()));
        }
        if let Some((_, version)) = all.iter().find(|(b, _)| b == "Chromium") {
            // Chromium without a brand of its own (Vivaldi, for one): the
            // User-Agent may still say which.
            for (token, browser) in [("Vivaldi/", "vivaldi"), ("YaBrowser/", "yandex"), ("OPR/", "opera")] {
                if let Some(v) = ua_version(user_agent, token) {
                    return id(browser, Some(v));
                }
            }
            return id("chromium", Some(version.clone()));
        }
    }
    for (token, browser) in [
        ("SamsungBrowser/", "samsung"),
        ("OPR/", "opera"),
        ("EdgA/", "edge"),
        ("Edg/", "edge"),
        ("Firefox/", "firefox"),
        ("Chrome/", "chrome"),
    ] {
        if let Some(v) = ua_version(user_agent, token) {
            return id(browser, Some(v));
        }
    }
    if user_agent.contains("Safari/") {
        return id("safari", ua_version(user_agent, "Version/"));
    }
    id("unknown", None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every built-in profile is named the way it would be named again.
    #[test]
    fn names_every_builtin_profile() {
        for name in ja4ke_core::profile::builtin_profile_names() {
            if name == "chrome-baseline" {
                continue;
            }
            let p = ja4ke_core::profile::builtin_profile(name).unwrap();
            let ua = p.meta.user_agent.as_deref().unwrap();
            let sec_ch_ua = p
                .headers
                .as_ref()
                .and_then(|h| h.navigate.iter().find(|(n, _)| n == "sec-ch-ua"))
                .map(|(_, v)| v.as_str());
            // Only the iPad needs the page's touch points; any phone reports some.
            let touch = name.contains("ipados").then_some(5);
            assert_eq!(identify(ua, sec_ch_ua, touch).name(), name, "{ua}");
        }
    }

    #[test]
    fn names_browsers_we_have_no_profile_for() {
        let cases = [
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/159.0.8154.40 Mobile/15E148 Safari/604.1",
                None,
                "chrome-159-ios",
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
                Some("\"Chromium\";v=\"159\", \"Not/A)Brand\";v=\"24\""),
                "chromium-159-windows",
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 YaBrowser/26.4.0.0 Safari/537.36",
                Some("\"Chromium\";v=\"159\", \"Not/A)Brand\";v=\"24\", \"YaBrowser\";v=\"26.4\""),
                "yandex-26-macos",
            ),
            (
                "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
                None,
                "firefox-140-linux",
            ),
            ("curl/8.0", None, "unknown-unknown-unknown"),
        ];
        for (ua, sec_ch_ua, name) in cases {
            assert_eq!(identify(ua, sec_ch_ua, None).name(), name, "{ua}");
        }
    }
}
