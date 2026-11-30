use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use parking_lot::Mutex;
use rand::RngCore;
use sha1::{Digest, Sha1};
use sing::{BoxStream, CancelToken, SocksHost, Socksaddr, SystemDialer, TlsClientOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf};
use tokio::sync::Mutex as AsyncMutex;
use url::Url;

use crate::error::HeadlessError;
use crate::http_client::TlsOptions;
use crate::profile::Profile;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const DEFLATE_TAIL: [u8; 4] = [0x00, 0x00, 0xff, 0xff];

const CHROME_HTTP1_NAV_ORDER: &[&str] = &[
    "Host",
    "Connection",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "Upgrade-Insecure-Requests",
    "",
    "User-Agent",
    "Accept",
    "Sec-Fetch-Site",
    "Sec-Fetch-Mode",
    "Sec-Fetch-User",
    "Sec-Fetch-Dest",
    "Sec-Fetch-Storage-Access",
    "Referer",
    "Accept-Encoding",
    "Accept-Language",
    "Cookie",
];

const CHROME_HTTP1_HEADER_ORDER: &[&str] = &[
    "Host",
    "Connection",
    "Content-Length",
    "sec-ch-ua-platform",
    "Pragma",
    "Cache-Control",
    "",
    "User-Agent",
    "sec-ch-ua",
    "Content-Type",
    "sec-ch-ua-mobile",
    "Accept",
    "Upgrade",
    "Origin",
    "Sec-WebSocket-Version",
    "Sec-Fetch-Site",
    "Sec-Fetch-Mode",
    "Sec-Fetch-Dest",
    "Sec-Fetch-Storage-Access",
    "Referer",
    "Accept-Encoding",
    "Accept-Language",
    "Sec-WebSocket-Key",
    "Sec-WebSocket-Extensions",
    "Sec-WebSocket-Protocol",
    "Cookie",
];

/// Formats an HTTP/1.1 request header block using Chrome's wire-level header order and casing.
pub fn format_chrome_http1_request(
    method: &str,
    request_uri: &str,
    host: &str,
    headers: &[(String, String)],
    content_length: Option<usize>,
) -> String {
    let mut values: HashMap<String, Vec<String>> = HashMap::new();
    let mut casing: HashMap<String, String> = HashMap::new();

    for (name, val) in headers {
        if name.eq_ignore_ascii_case("priority") || name.eq_ignore_ascii_case("host") {
            continue;
        }
        let key = name.to_ascii_lowercase();
        values.entry(key.clone()).or_default().push(val.clone());
        casing.entry(key).or_insert_with(|| name.clone());
    }

    if !values.contains_key("connection") {
        values.insert("connection".into(), vec!["keep-alive".into()]);
        casing.insert("connection".into(), "Connection".into());
    }
    if let Some(len) = content_length
        && len > 0
        && !values.contains_key("content-length")
    {
        values.insert("content-length".into(), vec![len.to_string()]);
        casing.insert("content-length".into(), "Content-Length".into());
    }

    let order = if values.contains_key("upgrade-insecure-requests") {
        CHROME_HTTP1_NAV_ORDER
    } else {
        CHROME_HTTP1_HEADER_ORDER
    };

    let mut placed: HashMap<String, bool> = HashMap::new();
    for &entry in order {
        if !entry.is_empty() {
            placed.insert(entry.to_ascii_lowercase(), true);
        }
    }
    placed.insert("host".into(), true);

    let mut unordered: BTreeMap<String, String> = BTreeMap::new();
    for (k, orig_case) in &casing {
        if !placed.contains_key(k) {
            unordered.insert(orig_case.clone(), k.clone());
        }
    }

    let mut out = String::with_capacity(512);
    out.push_str(method);
    out.push(' ');
    out.push_str(request_uri);
    out.push_str(" HTTP/1.1\r\n");

    for &entry in order {
        if entry.is_empty() {
            for (orig_case, lower_key) in &unordered {
                if let Some(vals) = values.get(lower_key) {
                    for v in vals {
                        out.push_str(orig_case);
                        out.push_str(": ");
                        out.push_str(v);
                        out.push_str("\r\n");
                    }
                }
            }
            continue;
        }
        if entry.eq_ignore_ascii_case("Host") {
            if !host.is_empty() {
                out.push_str("Host: ");
                out.push_str(host);
                out.push_str("\r\n");
            }
            continue;
        }
        let lower = entry.to_ascii_lowercase();
        if let Some(vals) = values.get(&lower) {
            for v in vals {
                out.push_str(entry);
                out.push_str(": ");
                out.push_str(v);
                out.push_str("\r\n");
            }
        }
    }
    out.push_str("\r\n");
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<(u16, String)>),
}

#[derive(Debug, Clone)]
pub struct WsHandshakeResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub subprotocol: Option<String>,
    pub permessage_deflate: bool,
}

#[derive(Clone)]
pub struct WebSocketDialer {
    pub profile: Profile,
    pub tls_options: TlsOptions,
    pub handshake_timeout: Duration,
    pub subprotocols: Vec<String>,
    pub enable_compression: bool,
}

impl WebSocketDialer {
    pub fn new(profile: Profile, tls_options: TlsOptions) -> Self {
        Self {
            profile,
            tls_options,
            handshake_timeout: Duration::from_secs(15),
            subprotocols: Vec::new(),
            enable_compression: false,
        }
    }

    pub async fn dial(
        &self,
        cancel: &CancelToken,
        url_str: &str,
        extra_headers: HeaderMap,
    ) -> Result<(WebSocketConn, WsHandshakeResponse), HeadlessError> {
        let fut = self.dial_inner(cancel, url_str, extra_headers);
        if self.handshake_timeout.is_zero() {
            fut.await
        } else {
            tokio::time::timeout(self.handshake_timeout, fut)
                .await
                .map_err(|_| HeadlessError::WebSocket("WebSocket handshake timed out".into()))?
        }
    }

    async fn dial_inner(
        &self,
        cancel: &CancelToken,
        url_str: &str,
        extra_headers: HeaderMap,
    ) -> Result<(WebSocketConn, WsHandshakeResponse), HeadlessError> {
        let parsed = Url::parse(url_str)
            .map_err(|e| HeadlessError::InvalidUrl(format!("{url_str}: {e}")))?;
        let is_wss = match parsed.scheme() {
            "wss" | "https" => true,
            "ws" | "http" => false,
            other => {
                return Err(HeadlessError::InvalidUrl(format!(
                    "unsupported WebSocket scheme: {other}"
                )));
            }
        };
        let host = parsed
            .host_str()
            .ok_or_else(|| HeadlessError::InvalidUrl("missing WebSocket host".into()))?
            .to_string();
        let default_port = if is_wss { 443 } else { 80 };
        let port = parsed.port().unwrap_or(default_port);

        let dialer = self
            .tls_options
            .dialer
            .clone()
            .unwrap_or_else(|| std::sync::Arc::new(SystemDialer::default()));
        let target = {
            let sa = Socksaddr::parse(&format!("{host}:{port}"));
            if sa.host == SocksHost::Empty {
                Socksaddr {
                    host: SocksHost::Fqdn(host.clone()),
                    port,
                }
            } else {
                sa
            }
        };

        let raw_stream = dialer.dial_stream(cancel, &target).await?;
        let stream: BoxStream = if is_wss {
            let sni = self
                .tls_options
                .server_name
                .clone()
                .unwrap_or_else(|| host.clone());
            let connector = TlsClientOptions {
                server_name: sni,
                insecure: self.tls_options.insecure_skip_verify,
                alpn: vec![b"http/1.1".to_vec()],
                root_pem_certs: self
                    .tls_options
                    .root_pem
                    .iter()
                    .map(|s| s.as_bytes().to_vec())
                    .collect(),
                utls_fingerprint: self.tls_options.utls_fingerprint,
                force_boring: self.tls_options.force_boring,
                ..Default::default()
            }
            .build()?;
            connector.connect(cancel, raw_stream).await? as BoxStream
        } else {
            raw_stream
        };

        let mut nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);
        let challenge_key = BASE64_STD.encode(nonce);

        let authority = match parsed.port() {
            Some(p) if p != default_port => format!("{host}:{p}"),
            _ => host.clone(),
        };
        let host_hdr = extra_headers
            .get("host")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string)
            .unwrap_or(authority);

        let mut req_headers: Vec<(String, String)> = vec![
            ("Upgrade".into(), "websocket".into()),
            ("Connection".into(), "Upgrade".into()),
            ("Sec-WebSocket-Key".into(), challenge_key.clone()),
            ("Sec-WebSocket-Version".into(), "13".into()),
        ];

        if !self.subprotocols.is_empty() {
            req_headers.push(("Sec-WebSocket-Protocol".into(), self.subprotocols.join(", ")));
        }

        let mut has_ua = false;
        let mut has_ext = false;
        for (k, v) in &extra_headers {
            let name = k.as_str();
            if name.eq_ignore_ascii_case("host")
                || name.eq_ignore_ascii_case("upgrade")
                || name.eq_ignore_ascii_case("connection")
                || name.eq_ignore_ascii_case("sec-websocket-key")
                || name.eq_ignore_ascii_case("sec-websocket-version")
            {
                continue;
            }
            if name.eq_ignore_ascii_case("sec-websocket-protocol") && !self.subprotocols.is_empty()
            {
                continue;
            }
            if name.eq_ignore_ascii_case("user-agent") {
                has_ua = true;
            }
            if name.eq_ignore_ascii_case("sec-websocket-extensions") {
                has_ext = true;
            }
            if let Ok(vs) = v.to_str() {
                req_headers.push((canonical_ws_header_name(name), vs.to_string()));
            }
        }
        if !has_ua {
            req_headers.push(("User-Agent".into(), self.profile.user_agent.clone()));
        }
        if self.enable_compression && !has_ext {
            req_headers.push((
                "Sec-WebSocket-Extensions".into(),
                "permessage-deflate; server_no_context_takeover; client_no_context_takeover"
                    .into(),
            ));
        }

        let request_uri = match parsed.query() {
            Some(q) => format!("{}?{q}", if parsed.path().is_empty() { "/" } else { parsed.path() }),
            None => {
                if parsed.path().is_empty() {
                    "/".to_string()
                } else {
                    parsed.path().to_string()
                }
            }
        };

        let wire_req =
            format_chrome_http1_request("GET", &request_uri, &host_hdr, &req_headers, None);

        let (read_half, mut write_half) = tokio::io::split(stream);
        write_half.write_all(wire_req.as_bytes()).await?;
        write_half.flush().await?;

        let mut reader = BufReader::new(read_half);
        let (status, resp_headers) = read_http1_response_headers(&mut reader).await?;

        let expected_accept = compute_accept_key(&challenge_key);
        let got_accept = resp_headers
            .get("sec-websocket-accept")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let got_upgrade = resp_headers
            .get("upgrade")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if status != StatusCode::SWITCHING_PROTOCOLS
            || !got_upgrade.eq_ignore_ascii_case("websocket")
            || got_accept != expected_accept
        {
            return Err(HeadlessError::WebSocket(format!(
                "bad WebSocket handshake: status={status}"
            )));
        }

        let (pm_deflate, server_no_ctx, client_no_ctx) = parse_permessage_deflate(&resp_headers);
        let subprotocol = resp_headers
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);

        let hs = WsHandshakeResponse {
            status,
            headers: resp_headers,
            subprotocol,
            permessage_deflate: pm_deflate,
        };
        let conn = WebSocketConn::new(reader, write_half, pm_deflate, server_no_ctx, client_no_ctx);
        Ok((conn, hs))
    }
}

impl Profile {
    pub fn websocket_dialer(&self, tls_options: TlsOptions) -> WebSocketDialer {
        WebSocketDialer::new(self.clone(), tls_options)
    }
}

pub struct WebSocketConn {
    reader: AsyncMutex<WsReadState>,
    writer: AsyncMutex<WsWriteState>,
    deflate_negotiated: bool,
}

struct WsReadState {
    io: BufReader<ReadHalf<BoxStream>>,
    decompressor: Option<Mutex<(Decompress, bool)>>,
}

struct WsWriteState {
    io: WriteHalf<BoxStream>,
    compressor: Option<Mutex<(Compress, bool)>>,
}

impl WebSocketConn {
    fn new(
        reader: BufReader<ReadHalf<BoxStream>>,
        writer: WriteHalf<BoxStream>,
        pm_deflate: bool,
        server_no_ctx: bool,
        client_no_ctx: bool,
    ) -> Self {
        let decompressor =
            pm_deflate.then(|| Mutex::new((Decompress::new(false), server_no_ctx)));
        let compressor = pm_deflate
            .then(|| Mutex::new((Compress::new(Compression::default(), false), client_no_ctx)));
        Self {
            reader: AsyncMutex::new(WsReadState {
                io: reader,
                decompressor,
            }),
            writer: AsyncMutex::new(WsWriteState {
                io: writer,
                compressor,
            }),
            deflate_negotiated: pm_deflate,
        }
    }

    pub fn permessage_deflate(&self) -> bool {
        self.deflate_negotiated
    }

    pub async fn send_text(&self, text: &str) -> Result<(), HeadlessError> {
        self.send_data_frame(0x1, text.as_bytes()).await
    }

    pub async fn send_binary(&self, payload: &[u8]) -> Result<(), HeadlessError> {
        self.send_data_frame(0x2, payload).await
    }

    pub async fn send_ping(&self, payload: &[u8]) -> Result<(), HeadlessError> {
        self.write_raw_frame(true, false, 0x9, payload).await
    }

    pub async fn send_pong(&self, payload: &[u8]) -> Result<(), HeadlessError> {
        self.write_raw_frame(true, false, 0xA, payload).await
    }

    pub async fn close(&self) -> Result<(), HeadlessError> {
        let _ = self.write_raw_frame(true, false, 0x8, &[]).await;
        let mut w = self.writer.lock().await;
        w.io.shutdown().await?;
        Ok(())
    }

    async fn send_data_frame(&self, opcode: u8, payload: &[u8]) -> Result<(), HeadlessError> {
        let mut w = self.writer.lock().await;
        if let Some(ref comp_mu) = w.compressor {
            let compressed = {
                let mut guard = comp_mu.lock();
                let (comp, no_ctx) = &mut *guard;
                if *no_ctx {
                    comp.reset();
                }
                let mut out = Vec::with_capacity(payload.len() + 16);
                comp.compress_vec(payload, &mut out, FlushCompress::Sync)
                    .map_err(|e| HeadlessError::WebSocket(format!("deflate compress: {e}")))?;
                if out.ends_with(&DEFLATE_TAIL) {
                    out.truncate(out.len() - 4);
                }
                out
            };
            write_masked_frame(&mut w.io, true, true, opcode, &compressed).await
        } else {
            write_masked_frame(&mut w.io, true, false, opcode, payload).await
        }
    }

    async fn write_raw_frame(
        &self,
        fin: bool,
        rsv1: bool,
        opcode: u8,
        payload: &[u8],
    ) -> Result<(), HeadlessError> {
        let mut w = self.writer.lock().await;
        write_masked_frame(&mut w.io, fin, rsv1, opcode, payload).await
    }

    pub async fn recv(&self) -> Result<WsMessage, HeadlessError> {
        let mut msg_opcode: Option<u8> = None;
        let mut msg_compressed = false;
        let mut msg_buf = Vec::new();

        loop {
            let (fin, rsv1, opcode, frame_data) = {
                let mut r = self.reader.lock().await;
                read_ws_frame(&mut r.io).await?
            };

            match opcode {
                0x8 => {
                    let close_info = if frame_data.len() >= 2 {
                        let code = u16::from_be_bytes([frame_data[0], frame_data[1]]);
                        let reason = String::from_utf8_lossy(&frame_data[2..]).into_owned();
                        Some((code, reason))
                    } else {
                        None
                    };
                    return Ok(WsMessage::Close(close_info));
                }
                0x9 => {
                    let _ = self.send_pong(&frame_data).await;
                    return Ok(WsMessage::Ping(frame_data));
                }
                0xA => {
                    return Ok(WsMessage::Pong(frame_data));
                }
                0x1 | 0x2 => {
                    if msg_opcode.is_some() {
                        return Err(HeadlessError::WebSocket(
                            "unexpected new data frame before FIN".into(),
                        ));
                    }
                    msg_opcode = Some(opcode);
                    msg_compressed = rsv1;
                    msg_buf.extend_from_slice(&frame_data);
                }
                0x0 => {
                    if msg_opcode.is_none() {
                        return Err(HeadlessError::WebSocket(
                            "unexpected continuation frame".into(),
                        ));
                    }
                    msg_buf.extend_from_slice(&frame_data);
                }
                other => {
                    return Err(HeadlessError::WebSocket(format!(
                        "unsupported WebSocket opcode: 0x{other:x}"
                    )));
                }
            }

            if fin {
                let final_opcode = msg_opcode.unwrap_or(0x2);
                let decoded = if msg_compressed {
                    let r = self.reader.lock().await;
                    let Some(ref dec_mu) = r.decompressor else {
                        return Err(HeadlessError::WebSocket(
                            "received RSV1 frame without permessage-deflate".into(),
                        ));
                    };
                    let mut guard = dec_mu.lock();
                    let (dec, no_ctx) = &mut *guard;
                    if *no_ctx {
                        dec.reset(false);
                    }
                    msg_buf.extend_from_slice(&DEFLATE_TAIL);
                    let mut out = Vec::with_capacity(msg_buf.len() * 2);
                    let mut in_pos = 0;
                    while in_pos < msg_buf.len() {
                        let before_in = dec.total_in();
                        out.reserve(4096);
                        dec.decompress_vec(
                            &msg_buf[in_pos..],
                            &mut out,
                            FlushDecompress::Sync,
                        )
                        .map_err(|e| {
                            HeadlessError::WebSocket(format!("permessage-deflate decode: {e}"))
                        })?;
                        let consumed = (dec.total_in() - before_in) as usize;
                        if consumed == 0 {
                            break;
                        }
                        in_pos += consumed;
                    }
                    out
                } else {
                    msg_buf
                };

                return match final_opcode {
                    0x1 => {
                        let s = String::from_utf8(decoded).map_err(|e| {
                            HeadlessError::WebSocket(format!("invalid UTF-8 text frame: {e}"))
                        })?;
                        Ok(WsMessage::Text(s))
                    }
                    _ => Ok(WsMessage::Binary(decoded)),
                };
            }
        }
    }
}

async fn write_masked_frame<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    fin: bool,
    rsv1: bool,
    opcode: u8,
    payload: &[u8],
) -> Result<(), HeadlessError> {
    let mut header = Vec::with_capacity(14 + payload.len());
    let b0 = (if fin { 0x80 } else { 0 }) | (if rsv1 { 0x40 } else { 0 }) | (opcode & 0x0f);
    header.push(b0);

    let len = payload.len();
    if len < 126 {
        header.push(0x80 | (len as u8));
    } else if len <= u16::MAX as usize {
        header.push(0x80 | 126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(0x80 | 127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }

    let mut mask = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut mask);
    header.extend_from_slice(&mask);
    for (i, &byte) in payload.iter().enumerate() {
        header.push(byte ^ mask[i & 3]);
    }

    writer.write_all(&header).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_ws_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<(bool, bool, u8, Vec<u8>), HeadlessError> {
    let mut hdr = [0u8; 2];
    reader.read_exact(&mut hdr).await?;
    let fin = (hdr[0] & 0x80) != 0;
    let rsv1 = (hdr[0] & 0x40) != 0;
    let opcode = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    let len_code = (hdr[1] & 0x7f) as usize;

    let payload_len = match len_code {
        126 => {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext).await?;
            u16::from_be_bytes(ext) as usize
        }
        127 => {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext).await?;
            let l = u64::from_be_bytes(ext);
            if l > (64 << 20) {
                return Err(HeadlessError::WebSocket(format!("WS frame too large: {l}")));
            }
            l as usize
        }
        n => n,
    };

    let mask_key = if masked {
        let mut mk = [0u8; 4];
        reader.read_exact(&mut mk).await?;
        Some(mk)
    } else {
        None
    };

    let mut data = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut data).await?;
        if let Some(mk) = mask_key {
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= mk[i & 3];
            }
        }
    }
    Ok((fin, rsv1, opcode, data))
}

async fn read_http1_response_headers<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<(StatusCode, HeaderMap), HeadlessError> {
    use tokio::io::AsyncBufReadExt;
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line).await?;
    if n == 0 {
        return Err(HeadlessError::WebSocket("EOF reading status line".into()));
    }
    let parts: Vec<&str> = status_line.trim_end().splitn(3, ' ').collect();
    if parts.len() < 2 {
        return Err(HeadlessError::WebSocket(format!(
            "malformed HTTP status line: {status_line:?}"
        )));
    }
    let code_u16: u16 = parts[1]
        .parse()
        .map_err(|e| HeadlessError::WebSocket(format!("invalid status code: {e}")))?;
    let status = StatusCode::from_u16(code_u16)
        .map_err(|e| HeadlessError::WebSocket(format!("invalid status: {e}")))?;

    let mut headers = HeaderMap::new();
    loop {
        let mut line = String::new();
        let read_n = reader.read_line(&mut line).await?;
        if read_n == 0 {
            return Err(HeadlessError::WebSocket("EOF in HTTP headers".into()));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.trim().as_bytes()),
                HeaderValue::from_str(v.trim()),
            )
        {
            headers.append(hn, hv);
        }
    }
    Ok((status, headers))
}

fn compute_accept_key(challenge_key: &str) -> String {
    let mut sha = Sha1::new();
    sha.update(challenge_key.as_bytes());
    sha.update(WS_GUID.as_bytes());
    BASE64_STD.encode(sha.finalize())
}

fn parse_permessage_deflate(headers: &HeaderMap) -> (bool, bool, bool) {
    for val in headers.get_all("sec-websocket-extensions") {
        let Ok(s) = val.to_str() else { continue };
        for ext in s.split(',') {
            let mut parts = ext.split(';').map(str::trim);
            let Some(name) = parts.next() else { continue };
            if !name.eq_ignore_ascii_case("permessage-deflate") {
                continue;
            }
            let mut server_no_ctx = false;
            let mut client_no_ctx = false;
            for param in parts {
                let pname = param.split('=').next().unwrap_or("").trim();
                if pname.eq_ignore_ascii_case("server_no_context_takeover") {
                    server_no_ctx = true;
                } else if pname.eq_ignore_ascii_case("client_no_context_takeover") {
                    client_no_ctx = true;
                }
            }
            return (true, server_no_ctx, client_no_ctx);
        }
    }
    (false, false, false)
}

fn canonical_ws_header_name(lower_or_mixed: &str) -> String {
    match lower_or_mixed.to_ascii_lowercase().as_str() {
        "sec-websocket-extensions" => "Sec-WebSocket-Extensions".into(),
        "sec-websocket-protocol" => "Sec-WebSocket-Protocol".into(),
        "user-agent" => "User-Agent".into(),
        "accept-encoding" => "Accept-Encoding".into(),
        "accept-language" => "Accept-Language".into(),
        "cache-control" => "Cache-Control".into(),
        "pragma" => "Pragma".into(),
        "origin" => "Origin".into(),
        "cookie" => "Cookie".into(),
        "sec-ch-ua" => "sec-ch-ua".into(),
        "sec-ch-ua-mobile" => "sec-ch-ua-mobile".into(),
        "sec-ch-ua-platform" => "sec-ch-ua-platform".into(),
        other => other
            .split('-')
            .map(|seg| {
                let mut ch = seg.chars();
                match ch.next() {
                    Some(first) => first.to_ascii_uppercase().to_string() + ch.as_str(),
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join("-"),
    }
}
