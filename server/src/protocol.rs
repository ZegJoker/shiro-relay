//! Shiro Relay wire protocol (versions 1–4): framing, path parsing, close code sanitization.

use base64::{engine::general_purpose::STANDARD as B64_STD, Engine as _};
use sha2::{Digest, Sha256};

pub const VERSION: &str = "2.0.0";
pub const PROTOCOL: u8 = 4;

pub const BIN_HCHUNK: u8 = 1;
pub const BIN_HBODY: u8 = 2;
pub const BIN_WBIN: u8 = 3;
pub const BIN_WTEXT: u8 = 4;

pub const MB: usize = 1024 * 1024;
pub const BODY_WINDOW: usize = 4 * MB;
pub const MIN_BODY_WINDOW: usize = 256 * 1024;
pub const BODY_SLICE: usize = 256 * 1024;

pub const STREAM_WINDOW: usize = 1024 * 1024;
pub const MIN_STREAM_WINDOW: usize = 64 * 1024;

pub const MAX_BODY_PROTO1: usize = 23 * MB;
pub const FRAME1_MAX: usize = 23 * MB;
pub const CLIENT_MAX_MESSAGE: usize = 24 * MB;
pub const OPEN_QUEUE_MAX: usize = 4 * MB;
pub const PARK_QUEUE_MAX: usize = 1 * MB;

pub const HEAD_TIMEOUT_MS: u64 = 120_000;
pub const REGISTER_TIMEOUT_MS: u64 = 10_000;

/// Negotiated protocol version: lower of desktop offered and relay max (clamped 1..=PROTOCOL).
pub fn negotiate_protocol(offered: Option<u64>, relay_max: u8) -> u8 {
    let max = relay_max.clamp(1, PROTOCOL);
    match offered {
        Some(n) if n >= 2 => (n.min(max as u64)) as u8,
        _ => 1,
    }
}

pub fn body_window_from_kb(kb: Option<usize>) -> usize {
    match kb {
        Some(v) if v > 0 => (v.saturating_mul(1024)).max(MIN_BODY_WINDOW),
        _ => BODY_WINDOW,
    }
}

pub fn stream_window_from_kb(kb: Option<usize>) -> usize {
    match kb {
        Some(v) if v > 0 => (v.saturating_mul(1024)).max(MIN_STREAM_WINDOW),
        _ => STREAM_WINDOW,
    }
}

/// Validates a 64-character lowercase hex SHA-256 token hash.
pub fn is_token_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Parses `/c/<token>[/rest]` -> `(token, rest)` where token is `[A-Za-z0-9_-]{16,128}`.
pub fn parse_client_path(path: &str) -> Option<(&str, &str)> {
    let stripped = path.strip_prefix("/c/")?;
    let (token, rest) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, "/"),
    };
    if !(16..=128).contains(&token.len()) {
        return None;
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some((token, rest))
}

pub fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    hex::encode(digest)
}

/// Encodes a protocol 2+ binary frame: `[kind: u8][idLen: u8][id: utf8][payload]`.
pub fn encode_binary(kind: u8, id: &str, payload: &[u8]) -> Result<Vec<u8>, &'static str> {
    let id_bytes = id.as_bytes();
    if id_bytes.len() > 255 {
        return Err("frame id too long");
    }
    let mut out = Vec::with_capacity(2 + id_bytes.len() + payload.len());
    out.push(kind);
    out.push(id_bytes.len() as u8);
    out.extend_from_slice(id_bytes);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes a protocol 2+ binary frame into `(kind, id, payload)`.
pub fn decode_binary(bytes: &[u8]) -> Option<(u8, String, &[u8])> {
    if bytes.len() < 2 {
        return None;
    }
    let kind = bytes[0];
    let id_len = bytes[1] as usize;
    let data_off = 2 + id_len;
    if bytes.len() < data_off {
        return None;
    }
    let id = String::from_utf8_lossy(&bytes[2..data_off]).into_owned();
    Some((kind, id, &bytes[data_off..]))
}

pub fn b64_encode(bytes: &[u8]) -> String {
    B64_STD.encode(bytes)
}

/// Decodes standard base64, tolerating whitespace/malformed padding without panicking.
pub fn b64_decode(text: &str) -> Vec<u8> {
    if let Ok(v) = B64_STD.decode(text) {
        return v;
    }
    let cleaned: String = text
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/' || *c == '=')
        .collect();
    B64_STD.decode(cleaned).unwrap_or_default()
}

/// WebSocket close codes a server may legally forward.
pub fn sanitize_close_code(code: Option<u16>) -> u16 {
    match code {
        Some(1000) => 1000,
        Some(c) if (3000..=4999).contains(&c) => c,
        _ => 1000,
    }
}

/// Truncates a close reason to at most `max_bytes` UTF-8 bytes on a character boundary.
pub fn close_reason(reason: &str, max_bytes: usize) -> String {
    if reason.len() <= max_bytes {
        return reason.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !reason.is_char_boundary(end) {
        end -= 1;
    }
    reason[..end].to_string()
}

pub fn format_ack(id: &str, n: usize) -> String {
    serde_json::json!({ "t": "ack", "id": id, "n": n }).to_string()
}

pub fn format_hcancel(id: &str) -> String {
    serde_json::json!({ "t": "hcancel", "id": id }).to_string()
}

pub fn format_hreqend(id: &str) -> String {
    serde_json::json!({ "t": "hreqend", "id": id }).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protocol_negotiation() {
        assert_eq!(negotiate_protocol(None, 4), 1);
        assert_eq!(negotiate_protocol(Some(1), 4), 1);
        assert_eq!(negotiate_protocol(Some(2), 4), 2);
        assert_eq!(negotiate_protocol(Some(3), 4), 3);
        assert_eq!(negotiate_protocol(Some(4), 4), 4);
        assert_eq!(negotiate_protocol(Some(99), 4), 4);
        assert_eq!(negotiate_protocol(Some(4), 2), 2);
    }

    #[test]
    fn test_binary_frame_roundtrip() {
        let payload = b"\x00\x01hello\xff";
        let frame = encode_binary(BIN_WBIN, "w42-99", payload).unwrap();
        let (kind, id, data) = decode_binary(&frame).unwrap();
        assert_eq!(kind, BIN_WBIN);
        assert_eq!(id, "w42-99");
        assert_eq!(data, payload);

        assert!(decode_binary(&[1]).is_none());
        assert!(decode_binary(&[1, 5, b'a', b'b']).is_none());
    }

    #[test]
    fn test_parse_client_path() {
        let tok = "AbCdEfGhIjKlMnOpQrStUvWxYz012345";
        assert_eq!(
            parse_client_path(&format!("/c/{tok}/__shiro_e2e__")),
            Some((tok, "/__shiro_e2e__"))
        );
        assert_eq!(
            parse_client_path(&format!("/c/{tok}/__alma_e2e__")),
            Some((tok, "/__alma_e2e__"))
        );
        assert_eq!(parse_client_path(&format!("/c/{tok}")), Some((tok, "/")));
        assert_eq!(parse_client_path("/c/short/path"), None);
        assert_eq!(parse_client_path("/healthz"), None);
    }

    #[test]
    fn test_close_reason_utf8_boundary() {
        let s = "🚀".repeat(40); // 160 bytes
        let cut = close_reason(&s, 120);
        assert!(cut.len() <= 120);
        assert_eq!(cut.len(), 120);
        assert_eq!(close_reason("hello", 120), "hello");
    }

    #[test]
    fn test_token_hash_validation() {
        let h = sha256_hex("test-token");
        assert!(is_token_hash(&h));
        assert!(!is_token_hash("not-a-hash"));
        assert!(!is_token_hash(&h.to_uppercase()));
    }
}
