use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme};
use sing::CancelToken;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio::sync::Mutex as AsyncMutex;
use url::Url;

use crate::error::HeadlessError;
use crate::profile::Profile;

pub const WEBTRANSPORT_BIDI_STREAM_TYPE: u64 = 0x41;
pub const WEBTRANSPORT_UNI_STREAM_TYPE: u64 = 0x54;
pub const CLOSE_WEBTRANSPORT_SESSION_CAPSULE: u64 = 0x2843;

const H3_STREAM_CONTROL: u64 = 0x00;
const H3_STREAM_QPACK_ENCODER: u64 = 0x02;
const H3_STREAM_QPACK_DECODER: u64 = 0x03;

const H3_FRAME_DATA: u64 = 0x00;
const H3_FRAME_HEADERS: u64 = 0x01;
const H3_FRAME_SETTINGS: u64 = 0x04;

const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;
const SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
const SETTINGS_H3_DATAGRAM: u64 = 0x33;
const SETTINGS_H3_DATAGRAM_DRAFT04: u64 = 0xffd277;
const SETTINGS_ENABLE_WEBTRANSPORT_DRAFT06: u64 = 0x2b603742;
const SETTINGS_WEBTRANSPORT_ENABLED: u64 = 0x2c7cf000;
const SETTINGS_WEBTRANSPORT_MAX_SESSIONS: u64 = 0x14e9cd29;
const SETTINGS_WEBTRANSPORT_MAX_SESSIONS_STD: u64 = 0xc671706a;

const WT_MAX_MESSAGE_SIZE: u64 = 8 << 20;

/// RFC 9000 Section 16 QUIC variable-length integer codec.
pub mod quicvarint {
    use super::*;

    pub const MAX_VARINT: u64 = (1 << 62) - 1;

    pub fn append(out: &mut Vec<u8>, val: u64) {
        if val <= 63 {
            out.push(val as u8);
        } else if val <= 16_383 {
            out.extend_from_slice(&((val as u16) | 0x4000).to_be_bytes());
        } else if val <= 1_073_741_823 {
            out.extend_from_slice(&((val as u32) | 0x8000_0000).to_be_bytes());
        } else {
            let clamped = val.min(MAX_VARINT);
            out.extend_from_slice(&(clamped | 0xc000_0000_0000_0000).to_be_bytes());
        }
    }

    pub fn decode_slice(buf: &[u8]) -> Result<(u64, usize), HeadlessError> {
        let Some(&first) = buf.first() else {
            return Err(HeadlessError::Quic("empty buffer decoding varint".into()));
        };
        let len = 1usize << (first >> 6);
        if buf.len() < len {
            return Err(HeadlessError::Quic("truncated QUIC varint".into()));
        }
        let val = match len {
            1 => u64::from(first & 0x3f),
            2 => u64::from(u16::from_be_bytes([first & 0x3f, buf[1]])),
            4 => u64::from(u32::from_be_bytes([first & 0x3f, buf[1], buf[2], buf[3]])),
            8 => u64::from_be_bytes([
                first & 0x3f,
                buf[1],
                buf[2],
                buf[3],
                buf[4],
                buf[5],
                buf[6],
                buf[7],
            ]),
            _ => unreachable!(),
        };
        Ok((val, len))
    }

    pub async fn read<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u64, HeadlessError> {
        let mut first = [0u8; 1];
        reader.read_exact(&mut first).await?;
        let len = 1usize << (first[0] >> 6);
        let mut raw = [0u8; 8];
        raw[0] = first[0] & 0x3f;
        if len > 1 {
            reader.read_exact(&mut raw[1..len]).await?;
        }
        let val = match len {
            1 => u64::from(raw[0]),
            2 => u64::from(u16::from_be_bytes([raw[0], raw[1]])),
            4 => u64::from(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])),
            8 => u64::from_be_bytes(raw),
            _ => unreachable!(),
        };
        Ok(val)
    }

    pub async fn peek<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<u64, HeadlessError> {
        let mut peeked = Vec::with_capacity(8);
        loop {
            let chunk = reader.fill_buf().await?;
            if chunk.is_empty() {
                return Err(HeadlessError::Quic("EOF peeking QUIC varint".into()));
            }
            let needed = if peeked.is_empty() {
                1usize << (chunk[0] >> 6)
            } else {
                1usize << (peeked[0] >> 6)
            };
            if peeked.is_empty() && chunk.len() >= needed {
                let (v, _) = decode_slice(&chunk[..needed])?;
                return Ok(v);
            }
            let take = (needed - peeked.len()).min(chunk.len());
            peeked.extend_from_slice(&chunk[..take]);
            if peeked.len() >= needed {
                let (v, _) = decode_slice(&peeked)?;
                return Ok(v);
            }
            reader.consume(take);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicTransport {
    WebTransport,
    Http3,
}

#[derive(Debug, Clone)]
pub struct QuicOptions {
    pub transport: QuicTransport,
    pub server_name: String,
    pub alpn: Vec<String>,
    pub insecure_skip_verify: bool,
    pub enable_datagrams: bool,
    pub keep_alive_period: Option<Duration>,
    pub max_idle_timeout: Option<Duration>,
    pub root_pem: Vec<String>,
}

impl Default for QuicOptions {
    fn default() -> Self {
        Self {
            transport: QuicTransport::WebTransport,
            server_name: String::new(),
            alpn: vec!["h3".into()],
            insecure_skip_verify: false,
            enable_datagrams: true,
            keep_alive_period: Some(Duration::from_secs(15)),
            max_idle_timeout: Some(Duration::from_secs(30)),
            root_pem: Vec::new(),
        }
    }
}

#[derive(Debug)]
struct SkipServerCertVerifier(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for SkipServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

impl Profile {
    pub async fn dial_quic(
        &self,
        cancel: &CancelToken,
        address: &str,
        options: QuicOptions,
    ) -> Result<(quinn::Endpoint, quinn::Connection), HeadlessError> {
        let addr: SocketAddr = match address.parse() {
            Ok(sa) => sa,
            Err(_) => tokio::net::lookup_host(address)
                .await?
                .next()
                .ok_or_else(|| HeadlessError::Quic(format!("failed to resolve {address}")))?,
        };
        let sni = if options.server_name.is_empty() {
            address
                .rsplit_once(':')
                .map(|(h, _)| h.trim_matches(['[', ']']).to_string())
                .unwrap_or_else(|| address.to_string())
        } else {
            options.server_name.clone()
        };

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = if options.insecure_skip_verify {
            rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| HeadlessError::Quic(format!("TLS 1.3 config: {e}")))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(SkipServerCertVerifier(provider)))
                .with_no_client_auth()
        } else {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            for pem in &options.root_pem {
                let mut slice = pem.as_bytes();
                for cert in collect_pem_certs(&mut slice)? {
                    roots
                        .add(cert)
                        .map_err(|e| HeadlessError::Quic(format!("add root cert: {e}")))?;
                }
            }
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|e| HeadlessError::Quic(format!("TLS 1.3 config: {e}")))?
                .with_root_certificates(roots)
                .with_no_client_auth()
        };

        let alpn_list = if options.alpn.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            options.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
        };
        tls_cfg.alpn_protocols = alpn_list;

        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| HeadlessError::Quic(format!("QuicClientConfig: {e}")))?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_bidi_streams(100u32.into());
        transport.max_concurrent_uni_streams(103u32.into());
        transport.stream_receive_window(6_291_456u32.into());
        transport.receive_window(15_728_640u32.into());
        if options.enable_datagrams {
            transport.datagram_receive_buffer_size(Some(65_536));
        } else {
            transport.datagram_receive_buffer_size(None);
        }
        transport.keep_alive_interval(options.keep_alive_period);
        if let Some(idle) = options.max_idle_timeout
            && let Ok(qt) = quinn::IdleTimeout::try_from(idle)
        {
            transport.max_idle_timeout(Some(qt));
        }
        client_cfg.transport_config(Arc::new(transport));

        let bind_addr = match addr.ip() {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let std_sock = UdpSocket::bind(bind_addr)?;
        std_sock.set_nonblocking(true)?;
        let runtime = quinn::default_runtime()
            .ok_or_else(|| HeadlessError::Quic("no Tokio runtime for quinn".into()))?;
        let mut endpoint =
            quinn::Endpoint::new(quinn::EndpointConfig::default(), None, std_sock, runtime)
                .map_err(|e| HeadlessError::Quic(format!("quinn endpoint: {e}")))?;
        endpoint.set_default_client_config(client_cfg);

        let connecting = endpoint
            .connect(addr, &sni)
            .map_err(|e| HeadlessError::Quic(format!("quinn connect init: {e}")))?;

        let conn = tokio::select! {
            res = connecting => res.map_err(|e| HeadlessError::Quic(format!("quinn handshake: {e}")))?,
            _ = cancel.cancelled() => {
                endpoint.close(0u32.into(), b"cancelled");
                return Err(HeadlessError::Quic("QUIC dial cancelled".into()));
            }
        };

        Ok((endpoint, conn))
    }
}

/// HTTP/3 Extended CONNECT WebTransport session with varint message framing (`wtsignal` compatible).
pub struct WebTransportSession {
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    session_id: u64,
    send_stream: AsyncMutex<quinn::SendStream>,
    recv_stream: AsyncMutex<BufReader<quinn::RecvStream>>,
    compress_deflate_raw: bool,
}

impl WebTransportSession {
    pub async fn dial(
        cancel: &CancelToken,
        profile: &Profile,
        endpoint_url: &str,
        server_name: &str,
        resolved_ip: Option<&str>,
        origin: &str,
        insecure_skip_verify: bool,
    ) -> Result<Self, HeadlessError> {
        let parsed = Url::parse(endpoint_url)
            .map_err(|e| HeadlessError::InvalidUrl(format!("{endpoint_url}: {e}")))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| HeadlessError::InvalidUrl("missing WebTransport host".into()))?;
        let port = parsed.port().unwrap_or(443);
        let compress = parsed
            .query_pairs()
            .any(|(k, v)| k == "compression" && v == "deflate-raw");

        let dial_addr = match resolved_ip {
            Some(ip) if !ip.is_empty() => {
                if ip.contains(':') && !ip.starts_with('[') {
                    format!("[{ip}]:{port}")
                } else {
                    format!("{ip}:{port}")
                }
            }
            _ => format!("{host}:{port}"),
        };
        let sni = if server_name.is_empty() {
            host.to_string()
        } else {
            server_name.to_string()
        };

        let (endpoint, qconn) = profile
            .dial_quic(
                cancel,
                &dial_addr,
                QuicOptions {
                    transport: QuicTransport::WebTransport,
                    server_name: sni,
                    alpn: vec!["h3".into()],
                    insecure_skip_verify,
                    enable_datagrams: true,
                    keep_alive_period: Some(Duration::from_secs(15)),
                    max_idle_timeout: Some(Duration::from_secs(30)),
                    root_pem: Vec::new(),
                },
            )
            .await?;

        // 1. Open HTTP/3 control, QPACK encoder, and QPACK decoder unidirectional streams.
        let mut ctrl_send = qconn
            .open_uni()
            .await
            .map_err(|e| HeadlessError::Quic(format!("open H3 control stream: {e}")))?;
        let settings_wire = build_chrome_h3_control_stream();
        ctrl_send
            .write_all(&settings_wire)
            .await
            .map_err(|e| HeadlessError::Quic(format!("write H3 SETTINGS: {e}")))?;

        let mut qpack_enc = qconn
            .open_uni()
            .await
            .map_err(|e| HeadlessError::Quic(format!("open QPACK encoder: {e}")))?;
        let mut enc_hdr = Vec::with_capacity(2);
        quicvarint::append(&mut enc_hdr, H3_STREAM_QPACK_ENCODER);
        qpack_enc
            .write_all(&enc_hdr)
            .await
            .map_err(|e| HeadlessError::Quic(format!("write QPACK encoder type: {e}")))?;

        let mut qpack_dec = qconn
            .open_uni()
            .await
            .map_err(|e| HeadlessError::Quic(format!("open QPACK decoder: {e}")))?;
        let mut dec_hdr = Vec::with_capacity(2);
        quicvarint::append(&mut dec_hdr, H3_STREAM_QPACK_DECODER);
        qpack_dec
            .write_all(&dec_hdr)
            .await
            .map_err(|e| HeadlessError::Quic(format!("write QPACK decoder type: {e}")))?;

        // Keep control/QPACK uni-streams open for the lifetime of the QUIC connection.
        let keep_conn = qconn.clone();
        tokio::spawn(async move {
            keep_conn.closed().await;
            let _ = (ctrl_send, qpack_enc, qpack_dec);
        });

        // 2. Accept peer uni-streams until we receive peer SETTINGS on stream type 0x00.
        let (settings_tx, settings_rx) = tokio::sync::oneshot::channel::<HashMap<u64, u64>>();
        let uni_conn = qconn.clone();
        tokio::spawn(async move {
            let mut tx_opt = Some(settings_tx);
            while let Ok(recv) = uni_conn.accept_uni().await {
                let mut br = BufReader::new(recv);
                let Ok(stype) = quicvarint::read(&mut br).await else {
                    continue;
                };
                if stype == H3_STREAM_CONTROL {
                    if let Some(tx) = tx_opt.take() {
                        tokio::spawn(async move {
                            if let Ok(map) = read_peer_h3_settings(&mut br).await {
                                let _ = tx.send(map);
                            }
                            let _ = tokio::io::copy(&mut br, &mut tokio::io::sink()).await;
                        });
                    }
                } else {
                    tokio::spawn(async move {
                        let _ = tokio::io::copy(&mut br, &mut tokio::io::sink()).await;
                    });
                }
            }
        });

        let peer_settings = tokio::select! {
            res = settings_rx => res.map_err(|_| HeadlessError::Quic("peer closed before H3 SETTINGS".into()))?,
            _ = cancel.cancelled() => {
                qconn.close(0u32.into(), b"cancelled");
                return Err(HeadlessError::Quic("WebTransport settings cancelled".into()));
            }
        };

        if peer_settings
            .get(&SETTINGS_ENABLE_CONNECT_PROTOCOL)
            .copied()
            .unwrap_or(0)
            == 0
        {
            qconn.close(0u32.into(), b"");
            return Err(HeadlessError::Quic(
                "wt: server did not enable extended connect".into(),
            ));
        }
        let wt_enabled = peer_settings
            .get(&SETTINGS_WEBTRANSPORT_ENABLED)
            .copied()
            .unwrap_or(0)
            != 0
            || peer_settings
                .get(&SETTINGS_ENABLE_WEBTRANSPORT_DRAFT06)
                .copied()
                .unwrap_or(0)
                != 0
            || peer_settings
                .get(&SETTINGS_WEBTRANSPORT_MAX_SESSIONS)
                .copied()
                .unwrap_or(0)
                != 0
            || peer_settings
                .get(&SETTINGS_WEBTRANSPORT_MAX_SESSIONS_STD)
                .copied()
                .unwrap_or(0)
                != 0;
        if !wt_enabled {
            qconn.close(0u32.into(), b"");
            return Err(HeadlessError::Quic(
                "wt: server did not enable webtransport".into(),
            ));
        }

        // 3. Open HTTP/3 Extended CONNECT request bidirectional stream.
        let (mut req_send, req_recv) = qconn
            .open_bi()
            .await
            .map_err(|e| HeadlessError::Quic(format!("open H3 request stream: {e}")))?;
        let session_id = req_send.id().index() * 4;

        let authority = match parsed.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };
        let path_and_query = match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => {
                if parsed.path().is_empty() {
                    "/".to_string()
                } else {
                    parsed.path().to_string()
                }
            }
        };

        let connect_frame =
            encode_webtransport_connect_headers(&authority, &path_and_query, origin);
        req_send
            .write_all(&connect_frame)
            .await
            .map_err(|e| HeadlessError::Quic(format!("send WT CONNECT headers: {e}")))?;

        let mut req_reader = BufReader::new(req_recv);
        let status = read_h3_response_status(&mut req_reader).await?;
        if !(200..300).contains(&status) {
            qconn.close(0u32.into(), b"");
            return Err(HeadlessError::Quic(format!("wt: connect status {status}")));
        }

        // Watch request stream DATA capsules for CLOSE_WEBTRANSPORT_SESSION (0x2843).
        let cap_conn = qconn.clone();
        tokio::spawn(async move {
            let _keep_req_send = req_send;
            let _ = watch_session_capsules(&mut req_reader).await;
            cap_conn.close(0u32.into(), b"");
        });

        // Drain incoming peer-initiated WebTransport bidi streams cleanly.
        let bidi_conn = qconn.clone();
        tokio::spawn(async move {
            while let Ok((_s, r)) = bidi_conn.accept_bi().await {
                tokio::spawn(async move {
                    let mut br = BufReader::new(r);
                    let _ = tokio::io::copy(&mut br, &mut tokio::io::sink()).await;
                });
            }
        });

        // 4. Open client-initiated WebTransport bidirectional stream (0x41 + session_id).
        let (mut wt_send, wt_recv) = qconn
            .open_bi()
            .await
            .map_err(|e| HeadlessError::Quic(format!("wt open stream: {e}")))?;
        let mut wt_hdr = Vec::with_capacity(16);
        quicvarint::append(&mut wt_hdr, WEBTRANSPORT_BIDI_STREAM_TYPE);
        quicvarint::append(&mut wt_hdr, session_id);
        wt_send
            .write_all(&wt_hdr)
            .await
            .map_err(|e| HeadlessError::Quic(format!("wt stream header: {e}")))?;

        Ok(Self {
            endpoint,
            conn: qconn,
            session_id,
            send_stream: AsyncMutex::new(wt_send),
            recv_stream: AsyncMutex::new(BufReader::new(wt_recv)),
            compress_deflate_raw: compress,
        })
    }

    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    pub fn connection(&self) -> &quinn::Connection {
        &self.conn
    }

    pub async fn send(&self, payload: &[u8]) -> Result<(), HeadlessError> {
        let wire_payload = if self.compress_deflate_raw {
            deflate_raw(payload)?
        } else {
            payload.to_vec()
        };
        let mut framed = Vec::with_capacity(wire_payload.len() + 8);
        quicvarint::append(&mut framed, wire_payload.len() as u64);
        framed.extend_from_slice(&wire_payload);

        let mut s = self.send_stream.lock().await;
        s.write_all(&framed)
            .await
            .map_err(|e| HeadlessError::Quic(format!("wt send: {e}")))?;
        Ok(())
    }

    pub async fn recv(&self) -> Result<Vec<u8>, HeadlessError> {
        let mut r = self.recv_stream.lock().await;
        let len = quicvarint::read(&mut *r).await?;
        if len > WT_MAX_MESSAGE_SIZE {
            return Err(HeadlessError::Quic(format!("wt message too large: {len}")));
        }
        let mut buf = vec![0u8; len as usize];
        r.read_exact(&mut buf).await?;
        if self.compress_deflate_raw {
            inflate_raw(&buf)
        } else {
            Ok(buf)
        }
    }

    pub fn close(&self) {
        self.conn.close(0u32.into(), b"");
        self.endpoint.close(0u32.into(), b"");
    }
}

fn build_chrome_h3_control_stream() -> Vec<u8> {
    let mut settings_payload = Vec::with_capacity(48);
    let pairs = [
        (SETTINGS_QPACK_MAX_TABLE_CAPACITY, 65_536u64),
        (SETTINGS_MAX_FIELD_SECTION_SIZE, 16_384u64),
        (SETTINGS_QPACK_BLOCKED_STREAMS, 100u64),
        (SETTINGS_ENABLE_CONNECT_PROTOCOL, 1u64),
        (SETTINGS_H3_DATAGRAM, 1u64),
        (SETTINGS_H3_DATAGRAM_DRAFT04, 1u64),
        (SETTINGS_ENABLE_WEBTRANSPORT_DRAFT06, 1u64),
    ];
    for (id, val) in pairs {
        quicvarint::append(&mut settings_payload, id);
        quicvarint::append(&mut settings_payload, val);
    }

    let mut out = Vec::with_capacity(64);
    quicvarint::append(&mut out, H3_STREAM_CONTROL);
    quicvarint::append(&mut out, H3_FRAME_SETTINGS);
    quicvarint::append(&mut out, settings_payload.len() as u64);
    out.extend_from_slice(&settings_payload);

    // RFC 9114 Section 7.2.8 GREASE frame (0x1f * N + 0x21).
    let grease_n = u64::from(rand::thread_rng().next_u32() & 0xffff);
    let grease_type = 0x1f * grease_n + 0x21;
    quicvarint::append(&mut out, grease_type);
    quicvarint::append(&mut out, 0);
    out
}

async fn read_peer_h3_settings<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<HashMap<u64, u64>, HeadlessError> {
    loop {
        let frame_type = quicvarint::read(reader).await?;
        let frame_len = quicvarint::read(reader).await?;
        if frame_len > 65_536 {
            return Err(HeadlessError::Quic("H3 control frame too large".into()));
        }
        let mut buf = vec![0u8; frame_len as usize];
        reader.read_exact(&mut buf).await?;
        if frame_type == H3_FRAME_SETTINGS {
            let mut settings = HashMap::new();
            let mut pos = 0;
            while pos < buf.len() {
                let (id, n1) = quicvarint::decode_slice(&buf[pos..])?;
                pos += n1;
                let (val, n2) = quicvarint::decode_slice(&buf[pos..])?;
                pos += n2;
                settings.insert(id, val);
            }
            return Ok(settings);
        }
    }
}

/// Encodes an HTTP/3 `HEADERS` frame using unindexed QPACK literals in Chrome's exact
/// WebTransport Extended CONNECT header order (`:scheme`, `:method`, `:authority`, `:path`, `:protocol`,
/// `sec-webtransport-http3-draft02`, `origin`).
pub fn encode_webtransport_connect_headers(authority: &str, path: &str, origin: &str) -> Vec<u8> {
    let mut qpack = Vec::with_capacity(128);
    // Required Insert Count = 0, Delta Base = 0
    qpack.push(0x00);
    qpack.push(0x00);

    let fields = [
        (":scheme", "https"),
        (":method", "CONNECT"),
        (":authority", authority),
        (":path", path),
        (":protocol", "webtransport"),
        ("sec-webtransport-http3-draft02", "1"),
        ("origin", origin),
    ];
    for (name, val) in fields {
        qpack_append_literal_field(&mut qpack, name, val);
    }

    let mut frame = Vec::with_capacity(qpack.len() + 8);
    quicvarint::append(&mut frame, H3_FRAME_HEADERS);
    quicvarint::append(&mut frame, qpack.len() as u64);
    frame.extend_from_slice(&qpack);
    frame
}

fn qpack_append_literal_field(out: &mut Vec<u8>, name: &str, value: &str) {
    // 001 N(0) H(0) + 3-bit name length prefix
    qpack_append_prefixed_int(out, 0x20, 3, name.len());
    out.extend_from_slice(name.as_bytes());
    // H(0) + 7-bit value length prefix
    qpack_append_prefixed_int(out, 0x00, 7, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn qpack_append_prefixed_int(out: &mut Vec<u8>, mask: u8, prefix_bits: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(mask | (val as u8));
    } else {
        out.push(mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

async fn read_h3_response_status<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u16, HeadlessError> {
    loop {
        let frame_type = quicvarint::read(reader).await?;
        let frame_len = quicvarint::read(reader).await?;
        if frame_len > (1 << 20) {
            return Err(HeadlessError::Quic("H3 response frame too large".into()));
        }
        let mut buf = vec![0u8; frame_len as usize];
        reader.read_exact(&mut buf).await?;
        if frame_type == H3_FRAME_HEADERS {
            return decode_qpack_status(&buf);
        }
    }
}

/// Decodes `:status` from a QPACK header block (supports indexed static table, literal with static
/// name reference `:status` index 24..28/63..71, and literal name/value, both raw and Huffman).
pub fn decode_qpack_status(block: &[u8]) -> Result<u16, HeadlessError> {
    if block.len() < 2 {
        return Err(HeadlessError::Quic("QPACK block too short".into()));
    }
    let (_, n1) = qpack_decode_prefixed_int(block, 8)?;
    let (_, n2) = qpack_decode_prefixed_int(&block[n1..], 7)?;
    let mut pos = n1 + n2;

    while pos < block.len() {
        let b = block[pos];
        if (b & 0x80) != 0 {
            // Indexed field line: 1 T(1=static) index(6+)
            let is_static = (b & 0x40) != 0;
            let (idx, used) = qpack_decode_prefixed_int(&block[pos..], 6)?;
            pos += used;
            if is_static
                && let Some((name, val)) = qpack_static_entry(idx)
                && name == ":status"
            {
                return val
                    .parse::<u16>()
                    .map_err(|e| HeadlessError::Quic(format!("bad :status {val}: {e}")));
            }
        } else if (b & 0x40) != 0 {
            // Literal field line with name reference: 01 N T(1=static) index(4+)
            let is_static = (b & 0x10) != 0;
            let (idx, used) = qpack_decode_prefixed_int(&block[pos..], 4)?;
            pos += used;
            let (val, v_used) = qpack_decode_string(&block[pos..], 7)?;
            pos += v_used;
            if is_static
                && let Some((name, _)) = qpack_static_entry(idx)
                && name == ":status"
            {
                return val
                    .parse::<u16>()
                    .map_err(|e| HeadlessError::Quic(format!("bad :status {val}: {e}")));
            }
        } else if (b & 0x20) != 0 {
            // Literal field line with literal name: 001 N H name_len(3+)
            let (name, n_used) = qpack_decode_string(&block[pos..], 3)?;
            pos += n_used;
            let (val, v_used) = qpack_decode_string(&block[pos..], 7)?;
            pos += v_used;
            if name == ":status" {
                return val
                    .parse::<u16>()
                    .map_err(|e| HeadlessError::Quic(format!("bad :status {val}: {e}")));
            }
        } else {
            return Err(HeadlessError::Quic(format!(
                "unsupported QPACK dynamic instruction: 0x{b:02x}"
            )));
        }
    }

    Err(HeadlessError::Quic("missing :status in H3 response".into()))
}

fn qpack_static_entry(idx: usize) -> Option<(&'static str, &'static str)> {
    match idx {
        24 => Some((":status", "103")),
        25 => Some((":status", "200")),
        26 => Some((":status", "304")),
        27 => Some((":status", "404")),
        28 => Some((":status", "503")),
        63 => Some((":status", "100")),
        64 => Some((":status", "204")),
        65 => Some((":status", "206")),
        66 => Some((":status", "302")),
        67 => Some((":status", "400")),
        68 => Some((":status", "403")),
        69 => Some((":status", "421")),
        70 => Some((":status", "425")),
        71 => Some((":status", "500")),
        _ => Some(("", "")),
    }
}

fn qpack_decode_prefixed_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), HeadlessError> {
    let Some(&first) = buf.first() else {
        return Err(HeadlessError::Quic("truncated QPACK int".into()));
    };
    let mask = if prefix_bits == 8 {
        0xffusize
    } else {
        (1usize << prefix_bits) - 1
    };
    let mut val = usize::from(first) & mask;
    if val < mask {
        return Ok((val, 1));
    }
    let mut shift = 0u32;
    let mut pos = 1;
    loop {
        let Some(&b) = buf.get(pos) else {
            return Err(HeadlessError::Quic("truncated QPACK multibyte int".into()));
        };
        pos += 1;
        val += (usize::from(b & 0x7f)) << shift;
        if (b & 0x80) == 0 {
            return Ok((val, pos));
        }
        shift += 7;
        if shift > 28 {
            return Err(HeadlessError::Quic("QPACK int overflow".into()));
        }
    }
}

fn qpack_decode_string(buf: &[u8], prefix_bits: u8) -> Result<(String, usize), HeadlessError> {
    let Some(&first) = buf.first() else {
        return Err(HeadlessError::Quic("truncated QPACK string".into()));
    };
    let huffman = (first & (1u8 << prefix_bits)) != 0;
    let (len, hdr_used) = qpack_decode_prefixed_int(buf, prefix_bits)?;
    if buf.len() < hdr_used + len {
        return Err(HeadlessError::Quic("truncated QPACK string payload".into()));
    }
    let raw = &buf[hdr_used..hdr_used + len];
    let decoded = if huffman {
        hpack_huffman_decode(raw)?
    } else {
        raw.to_vec()
    };
    let s = String::from_utf8_lossy(&decoded).into_owned();
    Ok((s, hdr_used + len))
}

/// RFC 7541 Appendix B canonical Huffman decoder (for QPACK/HPACK string literals).
fn hpack_huffman_decode(src: &[u8]) -> Result<Vec<u8>, HeadlessError> {
    // (code, bit_len) for symbols 0..=256 from RFC 7541 Appendix B
    const TABLE: [(u32, u8); 257] = [
        (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28), (0xfffffe4, 28),
        (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28), (0xfffffe8, 28), (0xffffea, 24),
        (0x3ffffffc, 30), (0xfffffe9, 28), (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28),
        (0xfffffec, 28), (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),
        (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28), (0xffffff4, 28),
        (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28), (0xffffff8, 28), (0xffffff9, 28),
        (0xffffffa, 28), (0xffffffb, 28), (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),
        (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11), (0x3fa, 10), (0x3fb, 10), (0xf9, 8),
        (0x7fb, 11), (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6), (0x0, 5), (0x1, 5), (0x2, 5),
        (0x19, 6), (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6), (0x1e, 6), (0x1f, 6), (0x5c, 7),
        (0xfb, 8), (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10), (0x1ffa, 13), (0x21, 6),
        (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7), (0x63, 7), (0x64, 7),
        (0x65, 7), (0x66, 7), (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7), (0x6b, 7), (0x6c, 7),
        (0x6d, 7), (0x6e, 7), (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7), (0xfc, 8), (0x73, 7),
        (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
        (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5), (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
        (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7), (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
        (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
        (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15), (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13),
        (0xffffffc, 28), (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20),
        (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23), (0x3fffd6, 22),
        (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23), (0x7fffdd, 23), (0x7fffde, 23),
        (0xffffeb, 24), (0x7fffdf, 23), (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22),
        (0x7fffe0, 23), (0xffffee, 24), (0x7fffe1, 23), (0x7fffe2, 23), (0x7fffe3, 23),
        (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23), (0x3fffd9, 22),
        (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24), (0x3fffda, 22), (0x1fffdd, 21),
        (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23),
        (0x1fffde, 21), (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24),
        (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23), (0x7fffec, 23), (0x1fffe0, 21),
        (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21), (0x7fffed, 23), (0x3fffe1, 22),
        (0x7fffee, 23), (0x7fffef, 23), (0xfffea, 20), (0x3fffe2, 22), (0x3fffe3, 22),
        (0x3fffe4, 22), (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),
        (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19), (0x3fffe7, 22),
        (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25), (0x3ffffe2, 26), (0x3ffffe3, 26),
        (0x3ffffe4, 26), (0x7ffffde, 27), (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24),
        (0x1ffffed, 25), (0x7fff2, 19), (0x1fffe3, 21), (0x3ffffe6, 26), (0x7ffffe0, 27),
        (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24), (0x1fffe4, 21),
        (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26), (0xffffffd, 28), (0x7ffffe3, 27),
        (0x7ffffe4, 27), (0x7ffffe5, 27), (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20),
        (0x1fffe6, 21), (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23),
        (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25), (0x1ffffef, 25), (0xfffff4, 24),
        (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23), (0x3ffffeb, 26), (0x7ffffe6, 27),
        (0x3ffffec, 26), (0x3ffffed, 26), (0x7ffffe7, 27), (0x7ffffe8, 27), (0x7ffffe9, 27),
        (0x7ffffea, 27), (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27),
        (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26), (0x3fffffff, 30),
    ];

    let mut out = Vec::with_capacity(src.len() * 2);
    let mut acc: u64 = 0;
    let mut bits: u8 = 0;

    for &byte in src {
        acc = (acc << 8) | u64::from(byte);
        bits += 8;
        loop {
            let mut matched = None;
            for (sym, &(code, blen)) in TABLE.iter().enumerate() {
                if bits >= blen {
                    let top = ((acc >> (bits - blen)) & ((1u64 << blen) - 1)) as u32;
                    if top == code {
                        matched = Some((sym, blen));
                        break;
                    }
                }
            }
            let Some((sym, blen)) = matched else {
                break;
            };
            if sym == 256 {
                return Err(HeadlessError::Quic("EOS in Huffman string".into()));
            }
            out.push(sym as u8);
            bits -= blen;
            acc &= if bits == 0 { 0 } else { (1u64 << bits) - 1 };
        }
    }
    Ok(out)
}

async fn watch_session_capsules<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(), HeadlessError> {
    let mut capsule_buf = Vec::new();
    loop {
        let frame_type = quicvarint::read(reader).await?;
        let frame_len = quicvarint::read(reader).await?;
        if frame_len > (1 << 20) {
            return Ok(());
        }
        let mut chunk = vec![0u8; frame_len as usize];
        reader.read_exact(&mut chunk).await?;
        if frame_type == H3_FRAME_DATA {
            capsule_buf.extend_from_slice(&chunk);
            while let Ok((cap_type, n1)) = quicvarint::decode_slice(&capsule_buf) {
                let Ok((cap_len, n2)) = quicvarint::decode_slice(&capsule_buf[n1..]) else {
                    break;
                };
                let total = n1 + n2 + (cap_len as usize);
                if capsule_buf.len() < total {
                    break;
                }
                if cap_type == CLOSE_WEBTRANSPORT_SESSION_CAPSULE {
                    return Ok(());
                }
                capsule_buf.drain(..total);
            }
        }
    }
}

fn deflate_raw(payload: &[u8]) -> Result<Vec<u8>, HeadlessError> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(payload)?;
    Ok(enc.finish()?)
}

fn inflate_raw(payload: &[u8]) -> Result<Vec<u8>, HeadlessError> {
    let mut dec = DeflateDecoder::new(payload);
    let mut out = Vec::new();
    dec.read_to_end(&mut out)?;
    Ok(out)
}

fn collect_pem_certs(pem: &mut &[u8]) -> Result<Vec<CertificateDer<'static>>, HeadlessError> {
    let text = std::str::from_utf8(pem)
        .map_err(|e| HeadlessError::Quic(format!("invalid PEM UTF-8: {e}")))?;
    let mut certs = Vec::new();
    let begin_marker = "-----BEGIN CERTIFICATE-----";
    let end_marker = "-----END CERTIFICATE-----";
    let mut rest = text;
    while let Some(start) = rest.find(begin_marker) {
        let after_begin = &rest[start + begin_marker.len()..];
        let Some(end) = after_begin.find(end_marker) else {
            break;
        };
        let b64: String = after_begin[..end]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        use base64::Engine;
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| HeadlessError::Quic(format!("PEM base64 decode: {e}")))?;
        certs.push(CertificateDer::from(der));
        rest = &after_begin[end + end_marker.len()..];
    }
    Ok(certs)
}
