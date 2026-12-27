//! Shared server configuration, agent registry, bridged client sockets, pending HTTP requests,
//! and resume grace state.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task::JoinHandle;

use crate::auth::AuthConfig;
use crate::protocol::{
    b64_encode, body_window_from_kb, encode_binary, format_hcancel, negotiate_protocol,
    stream_window_from_kb, BIN_WBIN, BIN_WTEXT, MB, OPEN_QUEUE_MAX, PARK_QUEUE_MAX, PROTOCOL,
};
use crate::turn::{RateLane, RateLimiter, TurnConfig};

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub host: String,
    pub port: u16,
    pub relay_protocol: u8,
    pub stream_window: usize,
    pub body_window: usize,
    pub max_body_bytes: usize,
    pub max_agents: usize,
    pub max_requests_per_agent: usize,
    pub max_sockets_per_agent: usize,
    pub stall_timeout_ms: u64,
    pub resume_grace_ms: u64,
    pub auth: AuthConfig,
    pub turn: TurnConfig,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            host: "0.0.0.0".to_string(),
            port: 8787,
            relay_protocol: PROTOCOL,
            stream_window: stream_window_from_kb(None),
            body_window: body_window_from_kb(None),
            max_body_bytes: 128 * MB,
            max_agents: 10_000,
            max_requests_per_agent: 256,
            max_sockets_per_agent: 256,
            stall_timeout_ms: 60_000,
            resume_grace_ms: 30_000,
            auth: AuthConfig::default(),
            turn: TurnConfig::default(),
        }
    }
}

impl RelayConfig {
    pub fn from_env() -> Self {
        let env_usize = |k: &str, fallback: usize| -> usize {
            std::env::var(k)
                .ok()
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(fallback)
        };
        let env_u64 = |k: &str, fallback: u64| -> u64 {
            std::env::var(k)
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(fallback)
        };
        let max_body_mb = env_usize("MAX_BODY_MB", 128);
        let max_body_bytes = if max_body_mb == 0 {
            usize::MAX
        } else {
            max_body_mb.saturating_mul(MB)
        };
        let relay_protocol = std::env::var("RELAY_PROTOCOL")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|n| negotiate_protocol(Some(n), PROTOCOL))
            .unwrap_or(PROTOCOL);
        let stream_kb = std::env::var("FLOW_STREAM_WINDOW_KB")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok());
        let body_kb = std::env::var("FLOW_BODY_WINDOW_KB")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok());

        Self {
            host: std::env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_string()),
            port: env_usize("PORT", 8787) as u16,
            relay_protocol,
            stream_window: stream_window_from_kb(stream_kb),
            body_window: body_window_from_kb(body_kb),
            max_body_bytes,
            max_agents: env_usize("MAX_AGENTS", 10_000),
            max_requests_per_agent: env_usize("MAX_REQUESTS_PER_AGENT", 256),
            max_sockets_per_agent: env_usize("MAX_SOCKETS_PER_AGENT", 256),
            stall_timeout_ms: env_u64("STALL_TIMEOUT_S", 60).saturating_mul(1000),
            resume_grace_ms: env_u64("RESUME_GRACE_S", 30).saturating_mul(1000),
            auth: AuthConfig::from_env(),
            turn: TurnConfig::from_env(),
        }
    }
}

#[derive(Debug)]
pub enum AgentOutgoing {
    Text(String),
    Binary(Vec<u8>),
    Close(u16, String),
}

#[derive(Debug)]
pub enum ClientOutgoing {
    Text(String),
    Binary(Vec<u8>),
    Close(u16, String),
}

#[derive(Debug, Clone)]
pub enum ClientPayload {
    Text(String),
    Binary(Vec<u8>),
}

impl ClientPayload {
    pub fn byte_len(&self) -> usize {
        match self {
            ClientPayload::Text(s) => s.len(),
            ClientPayload::Binary(b) => b.len(),
        }
    }
}

#[derive(Debug)]
pub struct HttpHeadResult {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub error: Option<String>,
}

pub struct PendingHttp {
    pub head_tx: Mutex<Option<oneshot::Sender<HttpHeadResult>>>,
    pub headers_sent: AtomicBool,
    pub body_tx: Mutex<Option<mpsc::UnboundedSender<Result<Bytes, String>>>>,
    pub credit: Mutex<i64>,
    pub credit_notify: Notify,
    pub cancelled: AtomicBool,
}

impl PendingHttp {
    pub fn new(
        body_window: usize,
    ) -> (
        Arc<Self>,
        oneshot::Receiver<HttpHeadResult>,
        mpsc::UnboundedReceiver<Result<Bytes, String>>,
    ) {
        let (head_tx, head_rx) = oneshot::channel();
        let (body_tx, body_rx) = mpsc::unbounded_channel();
        let entry = Arc::new(Self {
            head_tx: Mutex::new(Some(head_tx)),
            headers_sent: AtomicBool::new(false),
            body_tx: Mutex::new(Some(body_tx)),
            credit: Mutex::new(body_window as i64),
            credit_notify: Notify::new(),
            cancelled: AtomicBool::new(false),
        });
        (entry, head_rx, body_rx)
    }

    pub fn resolve_head(&self, res: HttpHeadResult) {
        if let Some(tx) = self.head_tx.lock().unwrap().take() {
            let _ = tx.send(res);
        }
    }

    pub fn enqueue_chunk(&self, bytes: Bytes) {
        if let Some(tx) = self.body_tx.lock().unwrap().as_ref() {
            let _ = tx.send(Ok(bytes));
        }
    }

    pub fn finish(&self) {
        if !self.headers_sent.load(Ordering::SeqCst) {
            self.resolve_head(HttpHeadResult {
                status: 200,
                headers: Vec::new(),
                error: None,
            });
        }
        self.body_tx.lock().unwrap().take();
        self.credit_notify.notify_waiters();
    }

    pub fn fail(&self, status: u16, message: String) {
        self.cancelled.store(true, Ordering::SeqCst);
        if !self.headers_sent.load(Ordering::SeqCst) {
            self.resolve_head(HttpHeadResult {
                status,
                headers: Vec::new(),
                error: Some(message),
            });
        } else if let Some(tx) = self.body_tx.lock().unwrap().take() {
            let _ = tx.send(Err(message));
        }
        self.credit_notify.notify_waiters();
    }

    pub fn add_credit(&self, n: usize, max_window: usize) {
        let mut guard = self.credit.lock().unwrap();
        *guard = (*guard + n as i64).min(max_window as i64);
        if *guard > 0 {
            self.credit_notify.notify_one();
        }
    }
}

struct FrameQueue {
    frames: Vec<ClientPayload>,
    bytes: usize,
}

pub struct BridgedClient {
    pub id: String,
    pub to_client: mpsc::UnboundedSender<ClientOutgoing>,
    pub agent_closed: AtomicBool,
    pre_open: Mutex<Option<FrameQueue>>,
    parked_queue: Mutex<Option<FrameQueue>>,
    current_agent: RwLock<Option<Arc<AgentEntry>>>,
}

impl BridgedClient {
    pub fn new(
        id: String,
        to_client: mpsc::UnboundedSender<ClientOutgoing>,
        agent: Arc<AgentEntry>,
    ) -> Arc<Self> {
        Arc::new(Self {
            id,
            to_client,
            agent_closed: AtomicBool::new(false),
            pre_open: Mutex::new(Some(FrameQueue {
                frames: Vec::new(),
                bytes: 0,
            })),
            parked_queue: Mutex::new(None),
            current_agent: RwLock::new(Some(agent)),
        })
    }

    pub fn current_agent(&self) -> Option<Arc<AgentEntry>> {
        self.current_agent.read().unwrap().clone()
    }

    pub fn set_agent(&self, agent: Option<Arc<AgentEntry>>) {
        *self.current_agent.write().unwrap() = agent;
    }

    pub fn flush_pre_open(&self, agent: &AgentEntry) {
        let queued = self.pre_open.lock().unwrap().take();
        if let Some(q) = queued {
            for item in q.frames {
                agent.send_client_payload(&self.id, item);
            }
        }
    }

    pub fn begin_park(&self) {
        self.set_agent(None);
        *self.pre_open.lock().unwrap() = None;
        *self.parked_queue.lock().unwrap() = Some(FrameQueue {
            frames: Vec::new(),
            bytes: 0,
        });
    }

    pub fn take_parked_frames(&self) -> Vec<ClientPayload> {
        self.parked_queue
            .lock()
            .unwrap()
            .take()
            .map(|q| q.frames)
            .unwrap_or_default()
    }

    /// Handles an incoming message from the phone WebSocket.
    /// Returns `Err((close_code, reason))` if a queue limit is exceeded.
    pub fn forward_from_client(&self, payload: ClientPayload) -> Result<(), (u16, &'static str)> {
        if self.agent_closed.load(Ordering::SeqCst) {
            return Ok(());
        }
        {
            let mut pre = self.pre_open.lock().unwrap();
            if let Some(q) = pre.as_mut() {
                q.bytes = q.bytes.saturating_add(payload.byte_len());
                if q.bytes > OPEN_QUEUE_MAX {
                    *pre = None;
                    return Err((1009, "Too much data before the desktop answered"));
                }
                q.frames.push(payload);
                return Ok(());
            }
        }
        if let Some(agent) = self.current_agent() {
            agent.send_client_payload(&self.id, payload);
            return Ok(());
        }
        let mut parked = self.parked_queue.lock().unwrap();
        if let Some(q) = parked.as_mut() {
            q.bytes = q.bytes.saturating_add(payload.byte_len());
            if q.bytes > PARK_QUEUE_MAX {
                *parked = None;
                return Err((1012, "Desktop disconnected"));
            }
            q.frames.push(payload);
        }
        Ok(())
    }

    pub fn close_from_agent(&self, code: u16, reason: String) {
        self.agent_closed.store(true, Ordering::SeqCst);
        *self.pre_open.lock().unwrap() = None;
        *self.parked_queue.lock().unwrap() = None;
        let _ = self.to_client.send(ClientOutgoing::Close(code, reason));
    }
}

pub struct AgentEntry {
    pub conn_id: u64,
    pub token_hash: String,
    pub proto: u8,
    pub resume: bool,
    pub account: Option<String>,
    pub tx: mpsc::UnboundedSender<AgentOutgoing>,
    pub pending_http: Mutex<HashMap<String, Arc<PendingHttp>>>,
    pub clients: Mutex<HashMap<String, Arc<BridgedClient>>>,
}

impl AgentEntry {
    pub fn send_text(&self, text: String) -> bool {
        self.tx.send(AgentOutgoing::Text(text)).is_ok()
    }

    pub fn send_json(&self, value: &serde_json::Value) -> bool {
        self.send_text(value.to_string())
    }

    pub fn send_binary(&self, frame: Vec<u8>) -> bool {
        self.tx.send(AgentOutgoing::Binary(frame)).is_ok()
    }

    pub fn send_close(&self, code: u16, reason: impl Into<String>) {
        let _ = self.tx.send(AgentOutgoing::Close(code, reason.into()));
    }

    pub fn send_client_payload(&self, id: &str, payload: ClientPayload) -> bool {
        if self.proto >= 2 {
            let encoded = match payload {
                ClientPayload::Binary(bytes) => encode_binary(BIN_WBIN, id, &bytes),
                ClientPayload::Text(text) => encode_binary(BIN_WTEXT, id, text.as_bytes()),
            };
            match encoded {
                Ok(buf) => self.send_binary(buf),
                Err(_) => false,
            }
        } else {
            let val = match payload {
                ClientPayload::Binary(bytes) => {
                    serde_json::json!({ "t": "wmsg", "id": id, "b": b64_encode(&bytes) })
                }
                ClientPayload::Text(text) => {
                    serde_json::json!({ "t": "wmsg", "id": id, "s": text })
                }
            };
            self.send_json(&val)
        }
    }

    pub fn fail_all_pending_http(&self, message: &str) {
        let entries: Vec<Arc<PendingHttp>> = {
            let mut map = self.pending_http.lock().unwrap();
            map.drain().map(|(_, v)| v).collect()
        };
        for entry in entries {
            entry.fail(502, message.to_string());
        }
    }

    pub fn cancel_http(&self, id: &str) {
        let removed = self.pending_http.lock().unwrap().remove(id);
        if let Some(entry) = removed {
            entry.cancelled.store(true, Ordering::SeqCst);
            entry.credit_notify.notify_waiters();
            self.send_text(format_hcancel(id));
        }
    }
}

struct ParkedSession {
    clients: HashMap<String, Arc<BridgedClient>>,
    grace_task: JoinHandle<()>,
}

pub struct RegisterResult {
    pub agent: Arc<AgentEntry>,
    pub resumed_ids: Option<Vec<String>>,
    pub flushed_frames: Vec<(String, Vec<ClientPayload>)>,
}

pub struct AppState {
    pub config: RelayConfig,
    pub http_client: reqwest::Client,
    pub agents: RwLock<HashMap<String, Arc<AgentEntry>>>,
    parked: RwLock<HashMap<String, ParkedSession>>,
    rate_limiter: Mutex<RateLimiter>,
    counter: AtomicU64,
}

impl AppState {
    pub fn new(config: RelayConfig) -> Arc<Self> {
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .expect("reqwest client");
        Arc::new(Self {
            config,
            http_client,
            agents: RwLock::new(HashMap::new()),
            parked: RwLock::new(HashMap::new()),
            rate_limiter: Mutex::new(RateLimiter::new()),
            counter: AtomicU64::new(1),
        })
    }

    pub fn next_id(&self, prefix: &str) -> String {
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}{n}")
    }

    pub fn next_conn_id(&self) -> u64 {
        self.counter.fetch_add(1, Ordering::Relaxed)
    }

    pub fn live_agent_count(&self) -> usize {
        self.agents.read().unwrap().len()
    }

    pub fn get_agent(&self, token_hash: &str) -> Option<Arc<AgentEntry>> {
        self.agents.read().unwrap().get(token_hash).cloned()
    }

    pub fn check_rate_limit(&self, lane: RateLane, subject: &str) -> bool {
        self.rate_limiter.lock().unwrap().take(lane, subject)
    }

    /// Registers a new agent, replacing any existing connection (with close `4000`) and
    /// optionally resuming listed bridged client sockets from the old/parked session.
    pub fn register_agent(
        &self,
        token_hash: String,
        proto: u8,
        resume_list: Option<HashSet<String>>,
        account: Option<String>,
        tx: mpsc::UnboundedSender<AgentOutgoing>,
    ) -> Result<RegisterResult, (u16, &'static str)> {
        let conn_id = self.next_conn_id();
        let new_agent = Arc::new(AgentEntry {
            conn_id,
            token_hash: token_hash.clone(),
            proto,
            resume: resume_list.is_some(),
            account,
            tx,
            pending_http: Mutex::new(HashMap::new()),
            clients: Mutex::new(HashMap::new()),
        });

        let old_agent = {
            let mut agents = self.agents.write().unwrap();
            let replacing = agents.contains_key(&token_hash);
            if !replacing && self.config.max_agents > 0 && agents.len() >= self.config.max_agents {
                return Err((1013, "Relay at capacity"));
            }
            agents.insert(token_hash.clone(), new_agent.clone())
        };

        let mut candidate_clients: HashMap<String, Arc<BridgedClient>> = HashMap::new();

        if let Some(old) = old_agent {
            old.send_close(4000, "Replaced by a newer connection");
            old.fail_all_pending_http("Desktop reconnected");
            let mut old_clients = old.clients.lock().unwrap();
            for (k, v) in old_clients.drain() {
                candidate_clients.insert(k, v);
            }
        }

        if let Some(parked) = self.parked.write().unwrap().remove(&token_hash) {
            parked.grace_task.abort();
            for (k, v) in parked.clients {
                candidate_clients.insert(k, v);
            }
        }

        let mut resumed_ids = None;
        let mut flushed_frames = Vec::new();

        if let Some(want_ids) = resume_list {
            let mut kept_ids = Vec::new();
            let mut new_clients = new_agent.clients.lock().unwrap();
            for (cid, client) in candidate_clients {
                if want_ids.contains(&cid) {
                    client.set_agent(Some(new_agent.clone()));
                    let items = client.take_parked_frames();
                    if !items.is_empty() {
                        flushed_frames.push((cid.clone(), items));
                    }
                    kept_ids.push(cid.clone());
                    new_clients.insert(cid, client);
                } else {
                    client.close_from_agent(1012, "Desktop reconnected".to_string());
                }
            }
            resumed_ids = Some(kept_ids);
        } else {
            for (_, client) in candidate_clients {
                client.close_from_agent(1012, "Desktop reconnected".to_string());
            }
        }

        Ok(RegisterResult {
            agent: new_agent,
            resumed_ids,
            flushed_frames,
        })
    }

    /// Unregisters a disconnected agent if it is still the active entry for `token_hash`.
    /// Parks bridged clients during resume grace if supported, else drops them with `1012`.
    pub fn unregister_agent(self: &Arc<Self>, token_hash: &str, conn_id: u64) {
        let removed = {
            let mut agents = self.agents.write().unwrap();
            match agents.get(token_hash) {
                Some(cur) if cur.conn_id == conn_id => agents.remove(token_hash),
                _ => None,
            }
        };

        let Some(agent) = removed else {
            return;
        };

        agent.fail_all_pending_http("Desktop disconnected from relay");

        let clients: HashMap<String, Arc<BridgedClient>> = {
            let mut map = agent.clients.lock().unwrap();
            map.drain().collect()
        };

        if clients.is_empty() {
            return;
        }

        if agent.resume && self.config.resume_grace_ms > 0 {
            for client in clients.values() {
                client.begin_park();
            }
            let state_weak = Arc::downgrade(self);
            let th = token_hash.to_string();
            let grace = Duration::from_millis(self.config.resume_grace_ms);
            let grace_task = tokio::spawn(async move {
                tokio::time::sleep(grace).await;
                if let Some(state) = state_weak.upgrade() {
                    let expired = state.parked.write().unwrap().remove(&th);
                    if let Some(session) = expired {
                        for (_, client) in session.clients {
                            client.close_from_agent(1012, "Desktop disconnected".to_string());
                        }
                    }
                }
            });
            let prev = self.parked.write().unwrap().insert(
                token_hash.to_string(),
                ParkedSession {
                    clients,
                    grace_task,
                },
            );
            if let Some(old) = prev {
                old.grace_task.abort();
                for (_, c) in old.clients {
                    c.close_from_agent(1012, "Desktop disconnected".to_string());
                }
            }
        } else {
            for (_, client) in clients {
                client.close_from_agent(1012, "Desktop disconnected".to_string());
            }
        }
    }

    pub fn remove_parked_client(&self, token_hash: &str, client_id: &str) {
        let mut parked = self.parked.write().unwrap();
        if let Some(session) = parked.get_mut(token_hash) {
            session.clients.remove(client_id);
        }
    }
}
