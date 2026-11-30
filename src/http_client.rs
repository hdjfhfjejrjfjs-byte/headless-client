use std::io::Read;
use std::sync::Arc;

use bytes::Bytes;
use flate2::read::{DeflateDecoder, GzDecoder};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use sing::{
    CancelToken, Dialer, SocksHost, Socksaddr, SystemDialer, TlsClientOptions, UtlsFingerprint,
};
use url::Url;

use crate::error::HeadlessError;
use crate::profile::{CHROME_ACCEPT_ENCODING, Profile, sec_fetch_site};

#[derive(Clone)]
pub struct TlsOptions {
    pub dialer: Option<Arc<dyn Dialer>>,
    pub server_name: Option<String>,
    pub insecure_skip_verify: bool,
    pub utls_fingerprint: Option<UtlsFingerprint>,
    pub force_boring: bool,
    pub root_pem: Vec<String>,
}

impl Default for TlsOptions {
    fn default() -> Self {
        Self {
            dialer: None,
            server_name: None,
            insecure_skip_verify: false,
            utls_fingerprint: Some(UtlsFingerprint::Chrome),
            force_boring: true,
            root_pem: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct HeadlessHttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

/// Browser-fingerprinted HTTP/1.1 & HTTP/2 client backed by `sing-tls` (`rama-boring`)
/// and automatic `gzip`/`deflate`/`br`/`zstd` decompression.
#[derive(Clone)]
pub struct HeadlessHttpClient {
    profile: Profile,
    tls_options: TlsOptions,
}

impl HeadlessHttpClient {
    pub fn new(profile: Profile, tls_options: TlsOptions) -> Self {
        Self {
            profile,
            tls_options,
        }
    }

    pub async fn execute(
        &self,
        cancel: &CancelToken,
        method: Method,
        url_str: &str,
        mut headers: HeaderMap,
        body: Bytes,
    ) -> Result<HeadlessHttpResponse, HeadlessError> {
        let parsed = Url::parse(url_str)
            .map_err(|e| HeadlessError::InvalidUrl(format!("{url_str}: {e}")))?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        let is_https = match scheme.as_str() {
            "https" => true,
            "http" => false,
            other => {
                return Err(HeadlessError::InvalidUrl(format!(
                    "unsupported HTTP scheme: {other}"
                )));
            }
        };
        let host = parsed
            .host_str()
            .ok_or_else(|| HeadlessError::InvalidUrl("missing host".into()))?
            .to_string();
        let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });

        if !headers.contains_key("accept-encoding")
            && let Ok(hv) = HeaderValue::from_str(CHROME_ACCEPT_ENCODING)
        {
            headers.insert(HeaderName::from_static("accept-encoding"), hv);
        }
        if !headers.contains_key("user-agent")
            && let Ok(hv) = HeaderValue::from_str(&self.profile.user_agent)
        {
            headers.insert(HeaderName::from_static("user-agent"), hv);
        }
        if headers.contains_key("sec-fetch-site") {
            let initiator = headers
                .get("origin")
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string)
                .or_else(|| {
                    headers
                        .get("referer")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|r| Url::parse(r).ok())
                        .map(|u| u.origin().ascii_serialization())
                })
                .unwrap_or_default();
            let site = sec_fetch_site(&initiator, url_str);
            headers.insert(
                HeaderName::from_static("sec-fetch-site"),
                HeaderValue::from_static(site),
            );
        }

        let dialer = self
            .tls_options
            .dialer
            .clone()
            .unwrap_or_else(|| Arc::new(SystemDialer::default()));
        let target = {
            let parsed_sa = Socksaddr::parse(&format!("{host}:{port}"));
            if parsed_sa.host == SocksHost::Empty {
                Socksaddr {
                    host: SocksHost::Fqdn(host.clone()),
                    port,
                }
            } else {
                parsed_sa
            }
        };

        let raw_stream = dialer.dial_stream(cancel, &target).await?;
        let sni = self
            .tls_options
            .server_name
            .clone()
            .unwrap_or_else(|| host.clone());

        let path_and_query = match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => parsed.path().to_string(),
        };
        let authority = match parsed.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };

        let (status, mut resp_headers, raw_body) = if is_https {
            let tls_connector = TlsClientOptions {
                server_name: sni,
                insecure: self.tls_options.insecure_skip_verify,
                alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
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
            let tls_stream = tls_connector.connect(cancel, raw_stream).await?;
            let negotiated = tls_stream
                .connection_state()
                .alpn_protocol
                .unwrap_or_default();

            if negotiated.as_slice() == b"h2" {
                let uri: Uri = format!("https://{authority}{path_and_query}")
                    .parse()
                    .map_err(|e| HeadlessError::Http(format!("invalid H2 URI: {e}")))?;
                let mut req_builder = Request::builder().method(method).uri(uri);
                for (k, v) in &headers {
                    req_builder = req_builder.header(k, v);
                }
                let req = req_builder
                    .body(Full::new(body))
                    .map_err(|e| HeadlessError::Http(format!("build H2 request: {e}")))?;

                let (mut sender, conn) = hyper::client::conn::http2::handshake(
                    TokioExecutor::new(),
                    TokioIo::new(tls_stream as sing::BoxStream),
                )
                .await
                .map_err(|e| HeadlessError::Http(format!("H2 handshake: {e}")))?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let resp = sender
                    .send_request(req)
                    .await
                    .map_err(|e| HeadlessError::Http(format!("H2 send_request: {e}")))?;
                let st = resp.status();
                let hd = resp.headers().clone();
                let collected = resp
                    .into_body()
                    .collect()
                    .await
                    .map_err(|e| HeadlessError::Http(format!("H2 body collect: {e}")))?
                    .to_bytes();
                (st, hd, collected)
            } else {
                Self::send_http1(
                    tls_stream as sing::BoxStream,
                    method,
                    &authority,
                    &path_and_query,
                    headers,
                    body,
                )
                .await?
            }
        } else {
            Self::send_http1(
                raw_stream,
                method,
                &authority,
                &path_and_query,
                headers,
                body,
            )
            .await?
        };

        let decoded = decompress_body(&mut resp_headers, raw_body)?;
        Ok(HeadlessHttpResponse {
            status,
            headers: resp_headers,
            body: decoded,
        })
    }

    async fn send_http1(
        stream: sing::BoxStream,
        method: Method,
        authority: &str,
        path_and_query: &str,
        mut headers: HeaderMap,
        body: Bytes,
    ) -> Result<(StatusCode, HeaderMap, Bytes), HeadlessError> {
        if !headers.contains_key("host")
            && let Ok(hv) = HeaderValue::from_str(authority)
        {
            headers.insert(HeaderName::from_static("host"), hv);
        }
        let uri: Uri = path_and_query
            .parse()
            .map_err(|e| HeadlessError::Http(format!("invalid H1 path: {e}")))?;
        let mut req_builder = Request::builder().method(method).uri(uri);
        for (k, v) in &headers {
            req_builder = req_builder.header(k, v);
        }
        let req = req_builder
            .body(Full::new(body))
            .map_err(|e| HeadlessError::Http(format!("build H1 request: {e}")))?;

        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| HeadlessError::Http(format!("H1 handshake: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| HeadlessError::Http(format!("H1 send_request: {e}")))?;
        let st = resp.status();
        let hd = resp.headers().clone();
        let collected = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| HeadlessError::Http(format!("H1 body collect: {e}")))?
            .to_bytes();
        Ok((st, hd, collected))
    }
}

fn decompress_body(headers: &mut HeaderMap, raw: Bytes) -> Result<Bytes, HeadlessError> {
    let Some(enc) = headers
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
    else {
        return Ok(raw);
    };

    let mut out = Vec::new();
    match enc.as_str() {
        "gzip" => {
            let mut dec = GzDecoder::new(raw.as_ref());
            dec.read_to_end(&mut out)?;
        }
        "deflate" => {
            let mut dec = DeflateDecoder::new(raw.as_ref());
            dec.read_to_end(&mut out)?;
        }
        "br" => {
            let mut dec = brotli::Decompressor::new(raw.as_ref(), 4096);
            dec.read_to_end(&mut out)?;
        }
        "zstd" => {
            let mut dec = ruzstd::decoding::StreamingDecoder::new(raw.as_ref())
                .map_err(|e| HeadlessError::Http(format!("zstd init: {e}")))?;
            dec.read_to_end(&mut out)?;
        }
        _ => return Ok(raw),
    }

    headers.remove("content-encoding");
    headers.remove("content-length");
    Ok(Bytes::from(out))
}
