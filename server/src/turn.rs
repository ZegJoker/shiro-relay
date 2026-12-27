//! TURN credential generation (coturn static-auth-secret HMAC-SHA1 + Cloudflare Managed TURN)
//! and token-bucket rate limiting.

use std::collections::HashMap;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as B64_STD, Engine as _};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;

use crate::protocol::sha256_hex;

type HmacSha1 = Hmac<Sha1>;

#[derive(Debug, Clone)]
pub struct TurnConfig {
    pub provider: String,
    pub urls: Vec<String>,
    pub secret: Option<String>,
    pub ttl: u64,
    pub cf_key_id: Option<String>,
    pub cf_api_token: Option<String>,
    pub cf_api_url: String,
}

impl Default for TurnConfig {
    fn default() -> Self {
        Self {
            provider: "coturn".to_string(),
            urls: Vec::new(),
            secret: None,
            ttl: 43_200,
            cf_key_id: None,
            cf_api_token: None,
            cf_api_url: "https://rtc.live.cloudflare.com".to_string(),
        }
    }
}

impl TurnConfig {
    pub fn from_env() -> Self {
        let non_empty = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let provider = non_empty("TURN_PROVIDER")
            .unwrap_or_else(|| "coturn".to_string())
            .to_lowercase();
        let urls = std::env::var("TURN_URLS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let ttl = std::env::var("TURN_TTL")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(43_200)
            .clamp(300, 86_400);
        let cf_api_url = non_empty("TURN_API_URL")
            .unwrap_or_else(|| "https://rtc.live.cloudflare.com".to_string())
            .trim_end_matches('/')
            .to_string();

        Self {
            provider,
            urls,
            secret: non_empty("TURN_SECRET"),
            ttl,
            cf_key_id: non_empty("TURN_KEY_ID"),
            cf_api_token: non_empty("TURN_KEY_API_TOKEN"),
            cf_api_url,
        }
    }

    pub fn is_enabled(&self) -> bool {
        if self.provider == "cloudflare" {
            self.cf_key_id.is_some() && self.cf_api_token.is_some()
        } else {
            !self.urls.is_empty() && self.secret.is_some()
        }
    }

    pub async fn mint(
        &self,
        http: &reqwest::Client,
        subject: Option<&str>,
    ) -> Result<Option<TurnCredentials>, String> {
        if self.provider == "cloudflare" {
            return self.mint_cloudflare(http, subject).await;
        }
        Ok(self.mint_coturn(subject))
    }

    pub fn mint_coturn(&self, subject: Option<&str>) -> Option<TurnCredentials> {
        let secret = self.secret.as_deref()?;
        if self.urls.is_empty() {
            return None;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let ttl = self.ttl.clamp(300, 86_400);
        let expires_at = now + ttl;
        let hash = sha256_hex(subject.unwrap_or("anon"));
        let id = &hash[..12];
        let username = format!("{expires_at}:{id}");

        let mut mac = HmacSha1::new_from_slice(secret.as_bytes()).ok()?;
        mac.update(username.as_bytes());
        let credential = B64_STD.encode(mac.finalize().into_bytes());

        Some(TurnCredentials {
            ice_servers: vec![IceServer {
                urls: self.urls.clone(),
                username: Some(username),
                credential: Some(credential),
            }],
            ttl,
            expires_at,
        })
    }

    async fn mint_cloudflare(
        &self,
        http: &reqwest::Client,
        subject: Option<&str>,
    ) -> Result<Option<TurnCredentials>, String> {
        let (Some(key_id), Some(token)) = (self.cf_key_id.as_deref(), self.cf_api_token.as_deref()) else {
            return Ok(None);
        };
        let ttl = self.ttl.clamp(300, 86_400);
        let hash = sha256_hex(subject.unwrap_or("anon"));
        let id = &hash[..12];
        let url = format!(
            "{}/v1/turn/keys/{}/credentials/generate-ice-servers",
            self.cf_api_url, key_id
        );
        let res = http
            .post(&url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "ttl": ttl, "customIdentifier": id }))
            .send()
            .await
            .map_err(|e| format!("cloudflare turn api unreachable: {e}"))?;
        if !res.status().is_success() {
            return Err(format!("cloudflare turn api answered {}", res.status().as_u16()));
        }
        let body: CfTurnResponse = res
            .json()
            .await
            .map_err(|e| format!("invalid cloudflare turn response: {e}"))?;
        let servers = body.ice_servers.unwrap_or_default();
        if servers.is_empty() {
            return Err("cloudflare turn api answered no iceServers".to_string());
        }
        let kept: Vec<IceServer> = servers
            .into_iter()
            .filter_map(|s| {
                let raw_urls = match s.urls {
                    CfUrls::One(u) => vec![u],
                    CfUrls::Many(v) => v,
                };
                let filtered: Vec<String> = raw_urls.into_iter().filter(|u| !is_port_53(u)).collect();
                if filtered.is_empty() {
                    None
                } else {
                    Some(IceServer {
                        urls: filtered,
                        username: s.username,
                        credential: s.credential,
                    })
                }
            })
            .collect();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Ok(Some(TurnCredentials {
            ice_servers: kept,
            ttl,
            expires_at: now + ttl,
        }))
    }
}

fn is_port_53(url: &str) -> bool {
    if let Some(rest) = url.split(":53").nth(1) {
        rest.is_empty() || rest.starts_with('?')
    } else {
        false
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IceServer {
    pub urls: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TurnCredentials {
    pub ice_servers: Vec<IceServer>,
    pub ttl: u64,
    pub expires_at: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CfTurnResponse {
    ice_servers: Option<Vec<CfIceServer>>,
}

#[derive(Debug, Deserialize)]
struct CfIceServer {
    urls: CfUrls,
    username: Option<String>,
    credential: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum CfUrls {
    One(String),
    Many(Vec<String>),
}

/// Token-bucket rate limiter matching the Cloudflare edition limits.
#[derive(Debug, Clone, Copy)]
pub enum RateLane {
    Turn,
    Agent,
    Push,
}

impl RateLane {
    fn key(self) -> &'static str {
        match self {
            RateLane::Turn => "turn",
            RateLane::Agent => "agent",
            RateLane::Push => "push",
        }
    }

    fn params(self) -> (f64, f64) {
        match self {
            RateLane::Turn => (10.0, 3_600.0),
            RateLane::Agent => (120.0, 60.0),
            RateLane::Push => (60.0, 60.0),
        }
    }
}

struct Bucket {
    tokens: f64,
    updated: Instant,
    expires_at: Instant,
}

pub struct RateLimiter {
    entries: HashMap<String, Bucket>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    pub fn take(&mut self, lane: RateLane, subject: &str) -> bool {
        let now = Instant::now();
        let (capacity, period_secs) = lane.params();
        let id = format!("{}:{subject}", lane.key());

        let tokens = match self.entries.get(&id) {
            Some(old) => {
                let elapsed = now.saturating_duration_since(old.updated).as_secs_f64();
                (old.tokens + elapsed * capacity / period_secs).min(capacity)
            }
            None => capacity,
        };
        if tokens < 1.0 {
            return false;
        }
        if !self.entries.contains_key(&id) && self.entries.len() >= 20_000 {
            self.entries.retain(|_, v| v.expires_at > now);
            if self.entries.len() >= 20_000 {
                return false;
            }
        }
        self.entries.insert(
            id,
            Bucket {
                tokens: tokens - 1.0,
                updated: now,
                expires_at: now + std::time::Duration::from_secs_f64(period_secs),
            },
        );
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_coturn_hmac_sha1_credentials() {
        let cfg = TurnConfig {
            provider: "coturn".into(),
            urls: vec!["turn:turn.example.com:3478?transport=udp".into()],
            secret: Some("static-turn-secret".into()),
            ttl: 3600,
            ..Default::default()
        };
        assert!(cfg.is_enabled());
        let creds = cfg.mint_coturn(Some("alice")).expect("creds");
        assert_eq!(creds.ttl, 3600);
        assert_eq!(creds.ice_servers.len(), 1);
        let server = &creds.ice_servers[0];
        let username = server.username.as_deref().unwrap();
        let credential = server.credential.as_deref().unwrap();

        // Independently verify HMAC-SHA1(secret, username)
        let mut mac = HmacSha1::new_from_slice(b"static-turn-secret").unwrap();
        mac.update(username.as_bytes());
        let want = B64_STD.encode(mac.finalize().into_bytes());
        assert_eq!(credential, want);
    }

    #[test]
    fn test_port_53_filter() {
        assert!(is_port_53("turn:turn.cloudflare.com:53?transport=udp"));
        assert!(is_port_53("turn:turn.cloudflare.com:53"));
        assert!(!is_port_53("turn:turn.cloudflare.com:5349?transport=tcp"));
        assert!(!is_port_53("turn:turn.cloudflare.com:3478?transport=udp"));
    }

    #[test]
    fn test_rate_limiter_burst() {
        let mut rl = RateLimiter::new();
        for _ in 0..10 {
            assert!(rl.take(RateLane::Turn, "sub:alice"));
        }
        assert!(!rl.take(RateLane::Turn, "sub:alice"));
    }
}
