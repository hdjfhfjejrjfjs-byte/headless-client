use http::{HeaderMap, HeaderName, HeaderValue};
use url::Url;

pub const MEASURED_CHROME_MAJOR_VERSION: usize = 151;
pub const CHROME_ACCEPT_ENCODING: &str = "gzip, deflate, br, zstd";

const GREASED_SEPARATORS: &[&str] = &[" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"];
const GREASED_VERSIONS: &[&str] = &["8", "99", "24"];
const SHUFFLE_PERMS_3: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

pub fn client_hint_brand_list(major_version: usize, product_brand: &str) -> String {
    let sep1 = GREASED_SEPARATORS[major_version % GREASED_SEPARATORS.len()];
    let sep2 = GREASED_SEPARATORS[(major_version + 1) % GREASED_SEPARATORS.len()];
    let grease_brand = format!("Not{sep1}A{sep2}Brand");
    let grease_ver = GREASED_VERSIONS[major_version % GREASED_VERSIONS.len()].to_string();
    let ver_str = major_version.to_string();

    let mut brands = vec![
        (grease_brand, grease_ver),
        ("Chromium".to_string(), ver_str.clone()),
    ];
    if !product_brand.is_empty() {
        brands.push((product_brand.to_string(), ver_str));
    }

    let shuffled = if brands.len() == 3 {
        let perm = SHUFFLE_PERMS_3[major_version % SHUFFLE_PERMS_3.len()];
        let mut out = vec![(String::new(), String::new()); 3];
        for (idx, &pos) in perm.iter().enumerate() {
            out[pos] = brands[idx].clone();
        }
        out
    } else {
        let mut out = vec![(String::new(), String::new()); 2];
        out[major_version % 2] = brands[0].clone();
        out[(major_version + 1) % 2] = brands[1].clone();
        out
    };

    shuffled
        .into_iter()
        .map(|(b, v)| format!("\"{b}\";v=\"{v}\""))
        .collect::<Vec<_>>()
        .join(", ")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestDest {
    Document,
    Script,
    Empty,
    WebSocket,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub name: String,
    pub user_agent: String,
    pub accept_language: String,
    pub client_hint_brands: String,
    pub client_hint_mobile: String,
    pub client_hint_platform: String,
    pub dtls_shuffle: bool,
    pub dtls_grease: bool,
    pub dtls13_mimic: bool,
}

impl Default for Profile {
    fn default() -> Self {
        Self::chrome_windows()
    }
}

impl Profile {
    pub fn chrome_windows() -> Self {
        let ver = MEASURED_CHROME_MAJOR_VERSION;
        Self {
            name: "ChromeWindows".into(),
            user_agent: format!(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{ver}.0.0.0 Safari/537.36"
            ),
            accept_language: "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7".into(),
            client_hint_brands: client_hint_brand_list(ver, "Google Chrome"),
            client_hint_mobile: "?0".into(),
            client_hint_platform: "\"Windows\"".into(),
            dtls_shuffle: true,
            dtls_grease: false,
            dtls13_mimic: false,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn user_agent(&self) -> &str {
        &self.user_agent
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = user_agent.into();
        self
    }

    pub fn with_accept_language(mut self, accept_language: impl Into<String>) -> Self {
        self.accept_language = accept_language.into();
        self
    }

    pub fn with_dtls13_mimicry(mut self) -> Self {
        self.dtls13_mimic = true;
        self
    }

    pub fn with_dtls_grease(mut self) -> Self {
        self.dtls_grease = true;
        self
    }

    pub fn headers(&self, dest: RequestDest) -> HeaderMap {
        let mut map = HeaderMap::new();
        insert_hdr(&mut map, "user-agent", &self.user_agent);
        insert_hdr(&mut map, "accept-language", &self.accept_language);
        if dest != RequestDest::WebSocket {
            insert_hdr(&mut map, "sec-ch-ua", &self.client_hint_brands);
            insert_hdr(&mut map, "sec-ch-ua-mobile", &self.client_hint_mobile);
            insert_hdr(&mut map, "sec-ch-ua-platform", &self.client_hint_platform);
        }

        let extras: &[(&str, &str)] = match dest {
            RequestDest::Document => &[
                ("upgrade-insecure-requests", "1"),
                (
                    "accept",
                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
                ),
                ("sec-fetch-site", "none"),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-user", "?1"),
                ("sec-fetch-dest", "document"),
                ("priority", "u=0, i"),
            ],
            RequestDest::Script => &[
                ("accept", "*/*"),
                ("sec-fetch-site", "cross-site"),
                ("sec-fetch-mode", "no-cors"),
                ("sec-fetch-dest", "script"),
                ("sec-fetch-storage-access", "none"),
                ("priority", "u=1"),
            ],
            RequestDest::Empty => &[
                ("accept", "*/*"),
                ("sec-fetch-site", "same-site"),
                ("sec-fetch-mode", "cors"),
                ("sec-fetch-dest", "empty"),
                ("priority", "u=1, i"),
            ],
            RequestDest::WebSocket => &[
                ("pragma", "no-cache"),
                ("cache-control", "no-cache"),
                ("accept-encoding", CHROME_ACCEPT_ENCODING),
                (
                    "sec-websocket-extensions",
                    "permessage-deflate; client_max_window_bits",
                ),
            ],
        };

        for &(k, v) in extras {
            insert_hdr(&mut map, k, v);
        }
        map
    }

    pub fn web_transport_connect_header(&self, origin: &str) -> HeaderMap {
        let mut map = HeaderMap::new();
        insert_hdr(&mut map, "sec-webtransport-http3-draft02", "1");
        insert_hdr(&mut map, "origin", origin);
        map
    }
}

fn insert_hdr(map: &mut HeaderMap, name: &'static str, val: &str) {
    if let Ok(hv) = HeaderValue::from_str(val) {
        map.insert(HeaderName::from_static(name), hv);
    }
}

fn default_scheme_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        _ => None,
    }
}

fn registrable_domain_heuristic(host: &str) -> &str {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() >= 2 {
        let suffix_len = parts[parts.len() - 2].len() + 1 + parts[parts.len() - 1].len();
        &host[host.len() - suffix_len..]
    } else {
        host
    }
}

pub fn sec_fetch_site(initiator: &str, target: &str) -> &'static str {
    if initiator.is_empty() {
        return "none";
    }
    let (Ok(init_u), Ok(tgt_u)) = (Url::parse(initiator), Url::parse(target)) else {
        return "cross-site";
    };
    let (Some(ih), Some(th)) = (init_u.host_str(), tgt_u.host_str()) else {
        return "cross-site";
    };
    let is = init_u.scheme().to_ascii_lowercase();
    let ts = tgt_u.scheme().to_ascii_lowercase();
    let ip = init_u.port().or_else(|| default_scheme_port(&is));
    let tp = tgt_u.port().or_else(|| default_scheme_port(&ts));
    let ih_l = ih.to_ascii_lowercase();
    let th_l = th.to_ascii_lowercase();

    if is == ts && ih_l == th_l && ip == tp {
        return "same-origin";
    }
    if is == ts
        && default_scheme_port(&is).is_some()
        && (ih_l == th_l
            || registrable_domain_heuristic(&ih_l) == registrable_domain_heuristic(&th_l))
    {
        return "same-site";
    }
    "cross-site"
}
