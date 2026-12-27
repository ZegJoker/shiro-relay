//! Relay authentication: open mode, constant-time RELAY_REGISTRATION_KEY, and
//! HS256 JWT (RELAY_TOKEN_SECRET accepting aud "shiro-relay" or "alma-relay",
//! exp/nbf checks, and REVOKED_SUB / REVOKED_JTI denylists).

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

pub const ACCEPTED_AUDIENCES: [&str; 2] = ["shiro-relay", "alma-relay"];

#[derive(Debug, Clone, Default)]
pub struct AuthConfig {
    pub registration_key: Option<String>,
    pub token_secret: Option<String>,
    pub token_message: Option<String>,
    pub revoked_sub: HashSet<String>,
    pub revoked_jti: HashSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    Allowed { subject: Option<String> },
    Denied { code: u16, reason: String, message: String },
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct JwtClaims {
    pub aud: Option<String>,
    pub sub: Option<String>,
    pub jti: Option<String>,
    pub exp: Option<i64>,
    pub nbf: Option<i64>,
}

impl AuthConfig {
    pub fn from_env() -> Self {
        let non_empty = |key: &str| {
            std::env::var(key)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let parse_csv = |key: &str| -> HashSet<String> {
            std::env::var(key)
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        };
        Self {
            registration_key: non_empty("RELAY_REGISTRATION_KEY"),
            token_secret: non_empty("RELAY_TOKEN_SECRET"),
            token_message: non_empty("RELAY_TOKEN_MESSAGE"),
            revoked_sub: parse_csv("REVOKED_SUB"),
            revoked_jti: parse_csv("REVOKED_JTI"),
        }
    }

    pub fn is_gated(&self) -> bool {
        self.token_secret.is_some() || self.registration_key.is_some()
    }

    pub fn is_revoked(&self, claims: &JwtClaims) -> bool {
        if let Some(sub) = claims.sub.as_deref() {
            if !sub.is_empty() && self.revoked_sub.contains(sub) {
                return true;
            }
        }
        if let Some(jti) = claims.jti.as_deref() {
            if !jti.is_empty() && self.revoked_jti.contains(jti) {
                return true;
            }
        }
        false
    }

    pub fn authorize(&self, presented: Option<&str>) -> AuthOutcome {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.authorize_at(presented, now)
    }

    pub fn authorize_at(&self, presented: Option<&str>, now_secs: i64) -> AuthOutcome {
        if let Some(secret) = self.token_secret.as_deref() {
            let token = presented.unwrap_or("");
            if let Some(claims) = verify_hs256_jwt(token, secret, now_secs) {
                if !self.is_revoked(&claims) {
                    return AuthOutcome::Allowed {
                        subject: claims.sub,
                    };
                }
            }
            return AuthOutcome::Denied {
                code: 4401,
                reason: "Relay token required".to_string(),
                message: self
                    .token_message
                    .clone()
                    .unwrap_or_else(|| "A valid relay token is required".to_string()),
            };
        }

        if let Some(expected_key) = self.registration_key.as_deref() {
            let given = presented.unwrap_or("");
            if !constant_time_eq(given.as_bytes(), expected_key.as_bytes()) {
                return AuthOutcome::Denied {
                    code: 4003,
                    reason: "Invalid registration key".to_string(),
                    message: "Invalid registration key".to_string(),
                };
            }
            return AuthOutcome::Allowed { subject: None };
        }

        AuthOutcome::Allowed { subject: None }
    }
}

/// Constant-time byte slice comparison using `subtle::ConstantTimeEq`.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Verifies an HS256 JWT signed with `secret` and audience `"shiro-relay"` or `"alma-relay"`.
pub fn verify_hs256_jwt(token: &str, secret: &str, now_secs: i64) -> Option<JwtClaims> {
    if token.len() > 8192 {
        return None;
    }
    let mut parts = token.split('.');
    let h_b64 = parts.next()?;
    let p_b64 = parts.next()?;
    let s_b64 = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let sig = URL_SAFE_NO_PAD.decode(s_b64).ok()?;
    let signing_input = format!("{h_b64}.{p_b64}");

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(signing_input.as_bytes());
    let expected = mac.finalize().into_bytes();
    if !constant_time_eq(&sig, expected.as_slice()) {
        return None;
    }

    let header_bytes = URL_SAFE_NO_PAD.decode(h_b64).ok()?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes).ok()?;
    if header.alg.as_deref() != Some("HS256") {
        return None;
    }

    let claims_bytes = URL_SAFE_NO_PAD.decode(p_b64).ok()?;
    let claims: JwtClaims = serde_json::from_slice(&claims_bytes).ok()?;

    let aud = claims.aud.as_deref()?;
    if !ACCEPTED_AUDIENCES.contains(&aud) {
        return None;
    }
    let sub = claims.sub.as_deref()?;
    if sub.is_empty() {
        return None;
    }
    if let Some(exp) = claims.exp {
        if exp <= now_secs {
            return None;
        }
    }
    if let Some(nbf) = claims.nbf {
        if nbf > now_secs {
            return None;
        }
    }

    Some(claims)
}

/// Extracts the bearer token from an `Authorization: Bearer <token>` header.
pub fn bearer_of(header: Option<&str>) -> Option<String> {
    let raw = header?.trim();
    if raw.is_empty() {
        return None;
    }
    let stripped = if raw.len() >= 7 && raw[..6].eq_ignore_ascii_case("bearer") && raw.as_bytes()[6].is_ascii_whitespace() {
        raw[7..].trim()
    } else {
        raw
    };
    if stripped.is_empty() {
        None
    } else {
        Some(stripped.to_string())
    }
}

/// Helper to mint an HS256 JWT (used in unit & integration tests).
pub fn sign_hs256_jwt(secret: &str, payload: &serde_json::Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).expect("valid json"));
    let signing_input = format!("{header}.{claims}");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(signing_input.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{signing_input}.{sig}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_open_relay_allows_everything() {
        let cfg = AuthConfig::default();
        assert!(!cfg.is_gated());
        assert_eq!(cfg.authorize(None), AuthOutcome::Allowed { subject: None });
    }

    #[test]
    fn test_registration_key_constant_time() {
        let cfg = AuthConfig {
            registration_key: Some("my-secret-key".into()),
            ..Default::default()
        };
        assert!(cfg.is_gated());
        assert_eq!(
            cfg.authorize(Some("my-secret-key")),
            AuthOutcome::Allowed { subject: None }
        );
        match cfg.authorize(Some("wrong-key")) {
            AuthOutcome::Denied { code, .. } => assert_eq!(code, 4003),
            other => panic!("expected 4003, got {other:?}"),
        }
    }

    #[test]
    fn test_hs256_jwt_audiences_exp_nbf_revocation() {
        let secret = "super-secret-jwt-key";
        let now = 1_700_000_000i64;
        let cfg = AuthConfig {
            token_secret: Some(secret.into()),
            revoked_sub: HashSet::from(["banned-user".into()]),
            revoked_jti: HashSet::from(["revoked-jti-1".into()]),
            ..Default::default()
        };

        let tok_shiro = sign_hs256_jwt(
            secret,
            &json!({ "sub": "alice", "aud": "shiro-relay", "jti": "ok-1", "exp": now + 60 }),
        );
        let tok_alma = sign_hs256_jwt(
            secret,
            &json!({ "sub": "bob", "aud": "alma-relay", "exp": now + 60 }),
        );
        let tok_bad_aud = sign_hs256_jwt(
            secret,
            &json!({ "sub": "alice", "aud": "other", "exp": now + 60 }),
        );
        let tok_expired = sign_hs256_jwt(
            secret,
            &json!({ "sub": "alice", "aud": "shiro-relay", "exp": now - 1 }),
        );
        let tok_future_nbf = sign_hs256_jwt(
            secret,
            &json!({ "sub": "alice", "aud": "shiro-relay", "nbf": now + 10, "exp": now + 60 }),
        );
        let tok_revoked_sub = sign_hs256_jwt(
            secret,
            &json!({ "sub": "banned-user", "aud": "shiro-relay", "exp": now + 60 }),
        );
        let tok_revoked_jti = sign_hs256_jwt(
            secret,
            &json!({ "sub": "alice", "aud": "shiro-relay", "jti": "revoked-jti-1", "exp": now + 60 }),
        );

        assert_eq!(
            cfg.authorize_at(Some(&tok_shiro), now),
            AuthOutcome::Allowed {
                subject: Some("alice".into())
            }
        );
        assert_eq!(
            cfg.authorize_at(Some(&tok_alma), now),
            AuthOutcome::Allowed {
                subject: Some("bob".into())
            }
        );

        for bad in [
            tok_bad_aud,
            tok_expired,
            tok_future_nbf,
            tok_revoked_sub,
            tok_revoked_jti,
            "not.a.jwt".into(),
        ] {
            match cfg.authorize_at(Some(&bad), now) {
                AuthOutcome::Denied { code, .. } => assert_eq!(code, 4401),
                other => panic!("expected 4401 for {bad}, got {other:?}"),
            }
        }
    }
}
