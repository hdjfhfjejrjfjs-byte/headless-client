#![forbid(unsafe_code)]

pub mod error;
pub mod http_client;
pub mod profile;
pub mod quic_wt;
pub mod rtc;
pub mod ws;

pub use webrtc;

pub use error::HeadlessError;
pub use http_client::{HeadlessHttpClient, HeadlessHttpResponse, TlsOptions};
pub use profile::{
    CHROME_ACCEPT_ENCODING, MEASURED_CHROME_MAJOR_VERSION, Profile, RequestDest,
    client_hint_brand_list, sec_fetch_site,
};
pub use quic_wt::{
    CLOSE_WEBTRANSPORT_SESSION_CAPSULE, QuicOptions, QuicTransport, WEBTRANSPORT_BIDI_STREAM_TYPE,
    WEBTRANSPORT_UNI_STREAM_TYPE, WebTransportSession, quicvarint,
};
pub use rtc::{
    OFFERED_AUDIO_EXTENSIONS, OFFERED_VIDEO_EXTENSIONS, WebRtcOptions, build_webrtc_api,
    build_webrtc_media_engine, build_webrtc_setting_engine,
};
pub use ws::{
    WebSocketConn, WebSocketDialer, WsHandshakeResponse, WsMessage, format_chrome_http1_request,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::Arc;

    use bytes::Bytes;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use http::{HeaderMap, Method, StatusCode};
    use rcgen::generate_simple_self_signed;
    use sing::{CancelToken, TlsServerOptions};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use webrtc::peer_connection::configuration::RTCConfiguration;

    #[test]
    fn test_profile_client_hints_and_sec_fetch_site() {
        let p = Profile::chrome_windows();
        assert!(p.client_hint_brands.contains("\"Google Chrome\";v=\"151\""));
        assert!(p.client_hint_brands.contains("\"Chromium\";v=\"151\""));
        assert!(p.client_hint_brands.contains("Not"));

        assert_eq!(sec_fetch_site("", "https://example.com/"), "none");
        assert_eq!(
            sec_fetch_site("https://example.com", "https://example.com/api"),
            "same-origin"
        );
        assert_eq!(
            sec_fetch_site("https://app.example.com", "https://api.example.com/v1"),
            "same-site"
        );
        assert_eq!(
            sec_fetch_site("https://other.org", "https://api.example.com/v1"),
            "cross-site"
        );

        let ws_hdrs = p.headers(RequestDest::WebSocket);
        let req_pairs: Vec<(String, String)> = ws_hdrs
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap().to_string()))
            .chain([
                ("Upgrade".into(), "websocket".into()),
                ("Connection".into(), "Upgrade".into()),
                ("Sec-WebSocket-Key".into(), "dGhlIHNhbXBsZSBub25jZQ==".into()),
                ("Sec-WebSocket-Version".into(), "13".into()),
            ])
            .collect();
        let raw_http1 = format_chrome_http1_request("GET", "/ws", "example.com", &req_pairs, None);
        let pos_conn = raw_http1.find("Connection:").unwrap();
        let pos_ua = raw_http1.find("User-Agent:").unwrap();
        let pos_pragma = raw_http1.find("Pragma:").unwrap();
        let pos_cc = raw_http1.find("Cache-Control:").unwrap();
        let pos_key = raw_http1.find("Sec-WebSocket-Key:").unwrap();
        let pos_ext = raw_http1.find("Sec-WebSocket-Extensions:").unwrap();
        assert!(pos_conn < pos_ua);
        assert!(pos_pragma < pos_cc);
        assert!(pos_key < pos_ext);
    }

    #[tokio::test]
    async fn test_https_boring_gzip_and_wss_e2e() {
        let cert = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();

        // 1. HTTPS + gzip decompression test
        let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let https_port = https_listener.local_addr().unwrap().port();
        let acceptor = TlsServerOptions {
            cert_pem: cert_pem.as_bytes().to_vec(),
            key_pem: key_pem.as_bytes().to_vec(),
            alpn: vec![b"http/1.1".to_vec()],
            ..Default::default()
        }
        .build()
        .unwrap();

        tokio::spawn(async move {
            let srv_cancel = CancelToken::new();
            let (tcp, _) = https_listener.accept().await.unwrap();
            let mut tls = acceptor.accept(&srv_cancel, Box::new(tcp)).await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = tls.read(&mut buf).await.unwrap();

            let mut gz = GzEncoder::new(Vec::new(), Compression::default());
            gz.write_all(b"headless-gzip-ok").unwrap();
            let compressed = gz.finish().unwrap();

            let resp_hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                compressed.len()
            );
            tls.write_all(resp_hdr.as_bytes()).await.unwrap();
            tls.write_all(&compressed).await.unwrap();
            let _ = tls.shutdown().await;
        });

        let profile = Profile::chrome_windows();
        let client = HeadlessHttpClient::new(
            profile.clone(),
            TlsOptions {
                server_name: Some("localhost".into()),
                root_pem: vec![cert_pem.clone()],
                ..Default::default()
            },
        );
        let cancel = CancelToken::new();
        let resp = client
            .execute(
                &cancel,
                Method::GET,
                &format!("https://127.0.0.1:{https_port}/hello"),
                profile.headers(RequestDest::Document),
                Bytes::new(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(resp.body.as_ref(), b"headless-gzip-ok");

        // 2. WSS WebSocket handshake & bidirectional message test
        let wss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wss_port = wss_listener.local_addr().unwrap().port();
        let wss_acceptor = TlsServerOptions {
            cert_pem: cert_pem.as_bytes().to_vec(),
            key_pem: key_pem.as_bytes().to_vec(),
            alpn: vec![b"http/1.1".to_vec()],
            ..Default::default()
        }
        .build()
        .unwrap();

        tokio::spawn(async move {
            let srv_cancel = CancelToken::new();
            let (tcp, _) = wss_listener.accept().await.unwrap();
            let tls = wss_acceptor.accept(&srv_cancel, Box::new(tcp)).await.unwrap();
            let (rh, mut wh) = tokio::io::split(tls);
            let mut br = BufReader::new(rh);
            let mut ws_key = String::new();
            loop {
                let mut line = String::new();
                br.read_line(&mut line).await.unwrap();
                let t = line.trim();
                if t.is_empty() {
                    break;
                }
                if let Some((k, v)) = t.split_once(':')
                    && k.trim().eq_ignore_ascii_case("sec-websocket-key")
                {
                    ws_key = v.trim().to_string();
                }
            }
            use base64::Engine;
            use sha1::{Digest, Sha1};
            let mut sha = Sha1::new();
            sha.update(ws_key.as_bytes());
            sha.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
            let accept = base64::engine::general_purpose::STANDARD.encode(sha.finalize());
            let hs = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            wh.write_all(hs.as_bytes()).await.unwrap();

            // Read 1 masked text frame ("ping-ws") and reply unmasked ("pong-ws")
            let mut hdr = [0u8; 2];
            br.read_exact(&mut hdr).await.unwrap();
            let len = (hdr[1] & 0x7f) as usize;
            let mut mask = [0u8; 4];
            br.read_exact(&mut mask).await.unwrap();
            let mut payload = vec![0u8; len];
            br.read_exact(&mut payload).await.unwrap();
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
            assert_eq!(&payload, b"ping-ws");

            let reply = b"pong-ws";
            wh.write_all(&[0x81, reply.len() as u8]).await.unwrap();
            wh.write_all(reply).await.unwrap();
            wh.flush().await.unwrap();
        });

        let ws_dialer = profile.websocket_dialer(TlsOptions {
            server_name: Some("localhost".into()),
            root_pem: vec![cert_pem],
            ..Default::default()
        });
        let (ws_conn, hs_resp) = ws_dialer
            .dial(
                &cancel,
                &format!("wss://127.0.0.1:{wss_port}/socket"),
                HeaderMap::new(),
            )
            .await
            .unwrap();
        assert_eq!(hs_resp.status, StatusCode::SWITCHING_PROTOCOLS);
        ws_conn.send_text("ping-ws").await.unwrap();
        let msg = ws_conn.recv().await.unwrap();
        assert_eq!(msg, WsMessage::Text("pong-ws".into()));
        ws_conn.close().await.unwrap();
    }

    #[tokio::test]
    async fn test_quic_varint_qpack_and_webrtc_loopback() {
        // 1. QUIC varint & QPACK status roundtrip
        for &val in &[0u64, 0x41, 0x2843, 1_000_000, 0x2b603742] {
            let mut v = Vec::new();
            quicvarint::append(&mut v, val);
            let (dec, used) = quicvarint::decode_slice(&v).unwrap();
            assert_eq!(dec, val);
            assert_eq!(used, v.len());
        }
        // Static QPACK index 25 => :status 200
        assert_eq!(quic_wt::decode_qpack_status(&[0x00, 0x00, 0xc0 | 25]).unwrap(), 200);

        // 2. WebRTC loopback DataChannel detach
        let api_a = build_webrtc_api(
            &WebRtcOptions {
                profile: Profile::chrome_windows().with_dtls13_mimicry(),
                answer_as_dtls_server: false,
                detach_data_channels: true,
            },
            None,
        )
        .unwrap();
        let api_b = build_webrtc_api(
            &WebRtcOptions {
                profile: Profile::chrome_windows(),
                answer_as_dtls_server: true,
                detach_data_channels: true,
            },
            None,
        )
        .unwrap();

        let pc_a = Arc::new(
            api_a
                .new_peer_connection(RTCConfiguration::default())
                .await
                .unwrap(),
        );
        let pc_b = Arc::new(
            api_b
                .new_peer_connection(RTCConfiguration::default())
                .await
                .unwrap(),
        );

        let (b_dc_tx, b_dc_rx) = tokio::sync::oneshot::channel();
        let b_dc_tx = Arc::new(tokio::sync::Mutex::new(Some(b_dc_tx)));
        pc_b.on_data_channel(Box::new(move |dc| {
            let b_dc_tx = b_dc_tx.clone();
            Box::pin(async move {
                let dc_clone = dc.clone();
                dc.on_open(Box::new(move || {
                    let b_dc_tx = b_dc_tx.clone();
                    let dc_inner = dc_clone.clone();
                    Box::pin(async move {
                        let raw = dc_inner.detach().await.unwrap();
                        if let Some(tx) = b_dc_tx.lock().await.take() {
                            let _ = tx.send(raw);
                        }
                    })
                }));
            })
        }));

        let dc_a = pc_a.create_data_channel("tunnel", None).await.unwrap();
        let (a_dc_tx, a_dc_rx) = tokio::sync::oneshot::channel();
        let a_dc_tx = Arc::new(tokio::sync::Mutex::new(Some(a_dc_tx)));
        let dc_a_for_open = dc_a.clone();
        dc_a.on_open(Box::new(move || {
            let a_dc_tx = a_dc_tx.clone();
            let dc_inner = dc_a_for_open.clone();
            Box::pin(async move {
                let raw = dc_inner.detach().await.unwrap();
                if let Some(tx) = a_dc_tx.lock().await.take() {
                    let _ = tx.send(raw);
                }
            })
        }));

        let offer = pc_a.create_offer(None).await.unwrap();
        let mut gather_a = pc_a.gathering_complete_promise().await;
        pc_a.set_local_description(offer).await.unwrap();
        let _ = gather_a.recv().await;

        let local_offer = pc_a.local_description().await.unwrap();
        pc_b.set_remote_description(local_offer).await.unwrap();
        let answer = pc_b.create_answer(None).await.unwrap();
        let mut gather_b = pc_b.gathering_complete_promise().await;
        pc_b.set_local_description(answer).await.unwrap();
        let _ = gather_b.recv().await;

        let local_answer = pc_b.local_description().await.unwrap();
        pc_a.set_remote_description(local_answer).await.unwrap();

        let (raw_a, raw_b) = tokio::join!(a_dc_rx, b_dc_rx);
        let raw_a = raw_a.unwrap();
        let raw_b = raw_b.unwrap();

        raw_a.write(&Bytes::from_static(b"rtc-hello")).await.unwrap();
        let mut recv_buf = [0u8; 32];
        let n = raw_b.read(&mut recv_buf).await.unwrap();
        assert_eq!(&recv_buf[..n], b"rtc-hello");

        let _ = pc_a.close().await;
        let _ = pc_b.close().await;
    }
}
