use std::io;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HeadlessError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("WebSocket error: {0}")]
    WebSocket(String),
    #[error("QUIC/WebTransport error: {0}")]
    Quic(String),
    #[error("WebRTC error: {0}")]
    WebRtc(String),
    #[error("Invalid URL: {0}")]
    InvalidUrl(String),
}

impl From<HeadlessError> for io::Error {
    fn from(err: HeadlessError) -> Self {
        match err {
            HeadlessError::Io(e) => e,
            other => io::Error::other(other.to_string()),
        }
    }
}
