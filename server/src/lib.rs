//! Shiro Relay HTTP & WebSocket server library (Axum + Tokio).

pub mod auth;
pub mod protocol;
pub mod state;
pub mod turn;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, HttpBody};
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::Router;
use bytes::Bytes;
use futures_util::{SinkExt, Stream, StreamExt};
use http_body_util::BodyExt;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::auth::{bearer_of, AuthOutcome};
use crate::protocol::{
    b64_decode, b64_encode, close_reason, decode_binary, format_ack, format_hcancel,
    format_hreqend, is_token_hash, negotiate_protocol, parse_client_path, sanitize_close_code,
    sha256_hex, BIN_HBODY, BIN_HCHUNK, BIN_WBIN, BIN_WTEXT, BODY_SLICE, CLIENT_MAX_MESSAGE,
    FRAME1_MAX, HEAD_TIMEOUT_MS, MAX_BODY_PROTO1, REGISTER_TIMEOUT_MS, VERSION,
};
use crate::state::{
    AgentEntry, AgentOutgoing, AppState, BridgedClient, ClientOutgoing, ClientPayload,
    HttpHeadResult, PendingHttp,
};
use crate::turn::RateLane;

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(handle_root))
        .route("/healthz", get(handle_healthz))
        .route("/turn", any(handle_turn))
        .route("/agent", get(handle_agent_upgrade))
        .fallback(handle_client_fallback)
        .with_state(state)
}

fn json_response(status: StatusCode, body: Value) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        ],
        body.to_string(),
    )
        .into_response()
}

fn offline_response() -> Response {
    (
        StatusCode::BAD_GATEWAY,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            (HeaderName::from_static("x-shiro-tunnel-offline"), "1"),
        ],
        json!({ "error": "Desktop is offline or the connect code is invalid" }).to_string(),
    )
        .into_response()
}

async fn handle_root() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        format!(
            "Shiro relay {VERSION} is running.\nUse this address in Shiro → More → Devices → Network & Relay.\n"
        ),
    )
}

async fn handle_healthz(State(state): State<Arc<AppState>>) -> Response {
    json_response(
        StatusCode::OK,
        json!({
            "ok": true,
            "service": "shiro-relay",
            "edition": "rust",
            "version": VERSION,
            "protocol": state.config.relay_protocol,
            "authRequired": state.config.auth.is_gated(),
            "turnEnabled": state.config.turn.is_enabled(),
            "pushEnabled": false,
            "agents": state.live_agent_count()
        }),
    )
}

async fn handle_turn(
    State(state): State<Arc<AppState>>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    if method != Method::POST {
        return json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            json!({ "error": "Method not allowed" }),
        );
    }

    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let bearer = bearer_of(auth_header);
    let shiro_token = headers
        .get("x-shiro-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let subject: String = if let Some(ref b) = bearer {
        if state.config.auth.is_gated() {
            match state.config.auth.authorize(Some(b)) {
                AuthOutcome::Allowed { subject } => {
                    subject.unwrap_or_else(|| "registration".to_string())
                }
                AuthOutcome::Denied { message, .. } => {
                    return json_response(StatusCode::UNAUTHORIZED, json!({ "error": message }));
                }
            }
        } else {
            match authenticate_live_tunnel(&state, shiro_token.as_deref()) {
                Some(subj) => subj,
                None => {
                    return json_response(
                        StatusCode::UNAUTHORIZED,
                        json!({ "error": "TURN authentication required" }),
                    );
                }
            }
        }
    } else {
        match authenticate_live_tunnel(&state, shiro_token.as_deref()) {
            Some(subj) => subj,
            None => {
                return json_response(
                    StatusCode::UNAUTHORIZED,
                    json!({ "error": "TURN authentication required" }),
                );
            }
        }
    };

    if !state.check_rate_limit(RateLane::Turn, &format!("sub:{subject}")) {
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "error": "TURN limit exceeded" }),
        );
    }

    match state
        .config
        .turn
        .mint(&state.http_client, Some(&subject))
        .await
    {
        Ok(Some(creds)) => json_response(StatusCode::OK, serde_json::to_value(creds).unwrap()),
        Ok(None) => json_response(
            StatusCode::NOT_FOUND,
            json!({ "error": "TURN not configured on this relay" }),
        ),
        Err(err) => {
            tracing::warn!("TURN mint failed: {err}");
            json_response(
                StatusCode::BAD_GATEWAY,
                json!({ "error": "TURN credential generation failed" }),
            )
        }
    }
}

fn authenticate_live_tunnel(state: &AppState, token: Option<&str>) -> Option<String> {
    let tok = token?;
    if tok.is_empty() || tok.len() > 512 {
        return None;
    }
    let hash = sha256_hex(tok);
    let agent = state.get_agent(&hash)?;
    Some(
        agent
            .account
            .clone()
            .unwrap_or_else(|| format!("tunnel:{hash}")),
    )
}

#[derive(Debug, Deserialize)]
struct AgentQuery {
    th: Option<String>,
}

async fn handle_agent_upgrade(
    State(state): State<Arc<AppState>>,
    Query(query): Query<AgentQuery>,
    headers: HeaderMap,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    let ws = match ws {
        Ok(u) => u,
        Err(_) => {
            return json_response(
                StatusCode::UPGRADE_REQUIRED,
                json!({ "error": "WebSocket upgrade required" }),
            );
        }
    };
    let expected_th = query.th.or_else(|| {
        headers
            .get("x-shiro-token-hash")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    });
    if let Some(ref th) = expected_th {
        if !is_token_hash(th) {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({ "error": "Missing or invalid token hash (th)" }),
            );
        }
    }
    ws.max_message_size(32 * 1024 * 1024)
        .on_upgrade(move |socket| run_agent_socket(state, socket, expected_th))
}

async fn run_agent_socket(state: Arc<AppState>, socket: WebSocket, expected_th: Option<String>) {
    let (mut ws_sink, mut ws_stream) = socket.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<AgentOutgoing>();

    let writer = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            match msg {
                AgentOutgoing::Text(text) => {
                    if ws_sink.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
                AgentOutgoing::Binary(bytes) => {
                    if ws_sink.send(Message::Binary(bytes.into())).await.is_err() {
                        break;
                    }
                }
                AgentOutgoing::Close(code, reason) => {
                    let frame = CloseFrame {
                        code,
                        reason: close_reason(&reason, 120).into(),
                    };
                    let _ = ws_sink.send(Message::Close(Some(frame))).await;
                    break;
                }
            }
        }
    });

    // Step 1: Wait for the initial `register` frame within REGISTER_TIMEOUT_MS.
    let reg_frame: Value = match wait_for_register(&mut ws_stream).await {
        Ok(frame) => frame,
        Err((code, reason)) => {
            let _ = out_tx.send(AgentOutgoing::Close(code, reason.to_string()));
            let _ = writer.await;
            return;
        }
    };

    let token_hash = reg_frame
        .get("tokenHash")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !is_token_hash(token_hash) {
        let _ = out_tx.send(AgentOutgoing::Text(
            json!({ "t": "error", "message": "Invalid token hash" }).to_string(),
        ));
        let _ = out_tx.send(AgentOutgoing::Close(4002, "Invalid token hash".to_string()));
        let _ = writer.await;
        return;
    }
    if let Some(ref expected) = expected_th {
        if expected != token_hash {
            let _ = out_tx.send(AgentOutgoing::Text(
                json!({ "t": "error", "message": "Token hash mismatch" }).to_string(),
            ));
            let _ = out_tx.send(AgentOutgoing::Close(
                4002,
                "Token hash mismatch".to_string(),
            ));
            let _ = writer.await;
            return;
        }
    }

    let presented_key = reg_frame.get("key").and_then(|v| v.as_str());
    let account = match state.config.auth.authorize(presented_key) {
        AuthOutcome::Allowed { subject } => subject,
        AuthOutcome::Denied {
            code,
            reason,
            message,
        } => {
            let _ = out_tx.send(AgentOutgoing::Text(
                json!({ "t": "error", "message": message }).to_string(),
            ));
            let _ = out_tx.send(AgentOutgoing::Close(code, reason));
            let _ = writer.await;
            return;
        }
    };

    let rate_subject = account
        .as_deref()
        .map(|s| format!("sub:{s}"))
        .unwrap_or_else(|| format!("th:{token_hash}"));
    if !state.check_rate_limit(RateLane::Agent, &rate_subject) {
        let _ = out_tx.send(AgentOutgoing::Close(1013, "Slow down".to_string()));
        let _ = writer.await;
        return;
    }

    let offered_proto = reg_frame.get("proto").and_then(|v| v.as_u64());
    let proto = negotiate_protocol(offered_proto, state.config.relay_protocol);
    let resume_list: Option<HashSet<String>> = reg_frame.get("resume").and_then(|v| {
        v.as_array().map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
    });

    let reg = match state.register_agent(
        token_hash.to_string(),
        proto,
        resume_list,
        account,
        out_tx.clone(),
    ) {
        Ok(r) => r,
        Err((code, reason)) => {
            let _ = out_tx.send(AgentOutgoing::Close(code, reason.to_string()));
            let _ = writer.await;
            return;
        }
    };

    let agent = reg.agent;
    let mut ack_msg = serde_json::Map::new();
    ack_msg.insert("t".into(), Value::String("registered".into()));
    ack_msg.insert("proto".into(), Value::Number(proto.into()));
    if proto >= 3 {
        ack_msg.insert(
            "window".into(),
            Value::Number((state.config.stream_window as u64).into()),
        );
    }
    if let Some(resumed) = reg.resumed_ids {
        ack_msg.insert(
            "resumed".into(),
            Value::Array(resumed.into_iter().map(Value::String).collect()),
        );
    }
    agent.send_json(&Value::Object(ack_msg));

    for (cid, items) in reg.flushed_frames {
        for item in items {
            agent.send_client_payload(&cid, item);
        }
    }

    // Step 2: Main frame dispatch loop.
    while let Some(next) = ws_stream.next().await {
        let msg = match next {
            Ok(m) => m,
            Err(_) => break,
        };
        match msg {
            Message::Binary(data) => {
                if agent.proto >= 2 {
                    handle_agent_binary(&agent, &data);
                }
            }
            Message::Text(text) => {
                if let Ok(frame) = serde_json::from_str::<Value>(&text) {
                    handle_agent_json(&state, &agent, frame);
                }
            }
            Message::Close(_) => break,
            Message::Ping(_) | Message::Pong(_) => {}
        }
    }

    state.unregister_agent(&agent.token_hash, agent.conn_id);
    drop(out_tx);
    let _ = writer.await;
}

async fn wait_for_register(
    ws_stream: &mut futures_util::stream::SplitStream<WebSocket>,
) -> Result<Value, (u16, &'static str)> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(REGISTER_TIMEOUT_MS);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err((4401, "Registration timeout"));
        }
        let next = tokio::time::timeout(remaining, ws_stream.next())
            .await
            .map_err(|_| (4401, "Registration timeout"))?;
        let msg = match next {
            Some(Ok(m)) => m,
            _ => return Err((4401, "Connection closed before register")),
        };
        match msg {
            Message::Text(text) => {
                let frame: Value = serde_json::from_str(&text)
                    .map_err(|_| (4002, "Malformed register frame"))?;
                if frame.get("t").and_then(|v| v.as_str()) == Some("register") {
                    return Ok(frame);
                }
                return Err((4002, "Expected register frame"));
            }
            Message::Ping(_) | Message::Pong(_) => continue,
            Message::Close(_) => return Err((4401, "Connection closed before register")),
            Message::Binary(_) => return Err((4002, "Expected JSON register frame")),
        }
    }
}

fn handle_agent_binary(agent: &AgentEntry, data: &[u8]) {
    let Some((kind, id, payload)) = decode_binary(data) else {
        return;
    };
    match kind {
        BIN_HCHUNK => {
            let entry = agent.pending_http.lock().unwrap().get(&id).cloned();
            if let Some(entry) = entry {
                entry.enqueue_chunk(Bytes::copy_from_slice(payload));
                if agent.proto >= 3 && !payload.is_empty() {
                    agent.send_text(format_ack(&id, payload.len()));
                }
            }
        }
        BIN_WBIN => {
            let client = agent.clients.lock().unwrap().get(&id).cloned();
            if let Some(client) = client {
                let _ = client
                    .to_client
                    .send(ClientOutgoing::Binary(payload.to_vec()));
                if agent.proto >= 3 && !payload.is_empty() {
                    agent.send_text(format_ack(&id, payload.len()));
                }
            }
        }
        BIN_WTEXT => {
            let client = agent.clients.lock().unwrap().get(&id).cloned();
            if let Some(client) = client {
                let text = String::from_utf8_lossy(payload).into_owned();
                let _ = client.to_client.send(ClientOutgoing::Text(text));
                if agent.proto >= 3 && !payload.is_empty() {
                    agent.send_text(format_ack(&id, payload.len()));
                }
            }
        }
        _ => {}
    }
}

fn handle_agent_json(state: &AppState, agent: &AgentEntry, frame: Value) {
    let Some(t) = frame.get("t").and_then(|v| v.as_str()) else {
        return;
    };
    match t {
        "hres" => {
            let id = frame.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let entry = agent.pending_http.lock().unwrap().get(id).cloned();
            let Some(entry) = entry else {
                agent.send_text(format_hcancel(id));
                return;
            };
            let status = frame
                .get("status")
                .and_then(|v| v.as_u64())
                .map(|s| s as u16)
                .unwrap_or(200);
            let mut headers = Vec::new();
            if let Some(obj) = frame.get("headers").and_then(|v| v.as_object()) {
                for (k, v) in obj {
                    if let Some(arr) = v.as_array() {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                headers.push((k.clone(), s.to_string()));
                            }
                        }
                    } else if let Some(s) = v.as_str() {
                        headers.push((k.clone(), s.to_string()));
                    }
                }
            }
            entry.resolve_head(HttpHeadResult {
                status,
                headers,
                error: None,
            });
        }
        "hchunk" => {
            let id = frame.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let Some(b64) = frame.get("b").and_then(|v| v.as_str()) else {
                return;
            };
            let entry = agent.pending_http.lock().unwrap().get(id).cloned();
            if let Some(entry) = entry {
                let decoded = b64_decode(b64);
                let len = decoded.len();
                entry.enqueue_chunk(Bytes::from(decoded));
                if agent.proto >= 3 && len > 0 {
                    agent.send_text(format_ack(id, len));
                }
            }
        }
        "hack" => {
            let id = frame.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let n = frame.get("n").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            if n == 0 {
                return;
            }
            let entry = agent.pending_http.lock().unwrap().get(id).cloned();
            if let Some(entry) = entry {
                entry.add_credit(n, state.config.body_window);
            }
        }
        "hend" => {
            let id = frame.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let entry = agent.pending_http.lock().unwrap().remove(id);
            if let Some(entry) = entry {
                entry.finish();
            }
        }
        "herr" => {
            let id = frame.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let msg = frame
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("Upstream error")
                .to_string();
            let entry = agent.pending_http.lock().unwrap().remove(id);
            if let Some(entry) = entry {
                entry.fail(502, msg);
            }
        }
        "wopened" => {
            let id = frame.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let client = agent.clients.lock().unwrap().get(id).cloned();
            if let Some(client) = client {
                client.flush_pre_open(agent);
            }
        }
        "werr" => {
            let id = frame.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let client = agent.clients.lock().unwrap().remove(id);
            if let Some(client) = client {
                client.close_from_agent(1011, "Desktop could not open the socket".to_string());
            }
        }
        "wmsg" => {
            let id = frame.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let client = agent.clients.lock().unwrap().get(id).cloned();
            let Some(client) = client else {
                return;
            };
            if let Some(s) = frame.get("s").and_then(|v| v.as_str()) {
                let len = s.len();
                let _ = client.to_client.send(ClientOutgoing::Text(s.to_string()));
                if agent.proto >= 3 && len > 0 {
                    agent.send_text(format_ack(id, len));
                }
            } else if let Some(b) = frame.get("b").and_then(|v| v.as_str()) {
                let decoded = b64_decode(b);
                let len = decoded.len();
                let _ = client.to_client.send(ClientOutgoing::Binary(decoded));
                if agent.proto >= 3 && len > 0 {
                    agent.send_text(format_ack(id, len));
                }
            }
        }
        "wclose" => {
            let id = frame.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let code = sanitize_close_code(
                frame
                    .get("code")
                    .and_then(|v| v.as_u64())
                    .map(|c| c as u16),
            );
            let reason = frame
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let client = agent.clients.lock().unwrap().remove(id);
            if let Some(client) = client {
                client.close_from_agent(code, reason);
            }
        }
        "push" => {
            let id = frame.get("id").and_then(|v| v.as_str()).unwrap_or("");
            agent.send_json(&json!({ "t": "pushed", "id": id, "unsupported": true }));
        }
        _ => {}
    }
}

async fn handle_client_fallback(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let uri = req.uri().clone();
    let path = uri.path();
    let Some((token, rest)) = parse_client_path(path) else {
        return json_response(StatusCode::NOT_FOUND, json!({ "error": "Not found" }));
    };

    let target_path = match uri.query() {
        Some(q) => format!("{rest}?{q}"),
        None => rest.to_string(),
    };
    let token_hash = sha256_hex(token);

    let is_ws = req
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);

    if is_ws {
        let (mut parts, _body) = req.into_parts();
        let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
            Ok(u) => u,
            Err(_) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "Invalid WebSocket upgrade" }),
                );
            }
        };
        return handle_client_ws(state, ws, token_hash, target_path);
    }

    handle_client_http(state, req, token_hash, target_path).await
}

fn handle_client_ws(
    state: Arc<AppState>,
    ws: WebSocketUpgrade,
    token_hash: String,
    target_path: String,
) -> Response {
    let Some(agent) = state.get_agent(&token_hash) else {
        return offline_response();
    };
    if state.config.max_sockets_per_agent > 0
        && agent.clients.lock().unwrap().len() >= state.config.max_sockets_per_agent
    {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "error": "Too many WebSockets on this relay" }),
        );
    }

    ws.max_message_size(CLIENT_MAX_MESSAGE)
        .on_upgrade(move |socket| run_client_socket(state, agent, socket, token_hash, target_path))
}

async fn run_client_socket(
    state: Arc<AppState>,
    initial_agent: Arc<AgentEntry>,
    socket: WebSocket,
    token_hash: String,
    target_path: String,
) {
    let (mut ws_sink, mut ws_stream) = socket.split();
    let (to_client_tx, mut to_client_rx) = mpsc::unbounded_channel::<ClientOutgoing>();
    let id = state.next_id("w");
    let client = BridgedClient::new(id.clone(), to_client_tx.clone(), initial_agent.clone());

    let at_cap = {
        let mut clients = initial_agent.clients.lock().unwrap();
        if state.config.max_sockets_per_agent > 0
            && clients.len() >= state.config.max_sockets_per_agent
        {
            true
        } else {
            clients.insert(id.clone(), client.clone());
            false
        }
    };
    if at_cap {
        let _ = ws_sink
            .send(Message::Close(Some(CloseFrame {
                code: 1013,
                reason: "Too many WebSockets".into(),
            })))
            .await;
        return;
    }

    if !initial_agent.send_json(&json!({ "t": "wopen", "id": id, "path": target_path })) {
        initial_agent.clients.lock().unwrap().remove(&id);
        let _ = ws_sink
            .send(Message::Close(Some(CloseFrame {
                code: 1012,
                reason: "Desktop disconnected".into(),
            })))
            .await;
        return;
    }

    let writer = tokio::spawn(async move {
        while let Some(msg) = to_client_rx.recv().await {
            match msg {
                ClientOutgoing::Text(text) => {
                    if ws_sink.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
                ClientOutgoing::Binary(bytes) => {
                    if ws_sink.send(Message::Binary(bytes.into())).await.is_err() {
                        break;
                    }
                }
                ClientOutgoing::Close(code, reason) => {
                    let frame = CloseFrame {
                        code,
                        reason: close_reason(&reason, 120).into(),
                    };
                    let _ = ws_sink.send(Message::Close(Some(frame))).await;
                    break;
                }
            }
        }
    });

    let mut close_code: u16 = 1000;
    let mut close_text = String::new();

    while let Some(next) = ws_stream.next().await {
        let msg = match next {
            Ok(m) => m,
            Err(_) => {
                close_code = 1006;
                break;
            }
        };
        let proto = client.current_agent().map(|a| a.proto).unwrap_or(1);
        let cap = if proto >= 2 {
            CLIENT_MAX_MESSAGE
        } else {
            FRAME1_MAX
        };
        match msg {
            Message::Text(text) => {
                let s = text.to_string();
                if s.len() > cap {
                    let _ = to_client_tx.send(ClientOutgoing::Close(
                        1009,
                        "Message too large".to_string(),
                    ));
                    close_code = 1009;
                    break;
                }
                if let Err((code, reason)) = client.forward_from_client(ClientPayload::Text(s)) {
                    let _ = to_client_tx.send(ClientOutgoing::Close(code, reason.to_string()));
                    close_code = code;
                    break;
                }
            }
            Message::Binary(bytes) => {
                if bytes.len() > cap {
                    let _ = to_client_tx.send(ClientOutgoing::Close(
                        1009,
                        "Message too large".to_string(),
                    ));
                    close_code = 1009;
                    break;
                }
                if let Err((code, reason)) =
                    client.forward_from_client(ClientPayload::Binary(bytes.to_vec()))
                {
                    let _ = to_client_tx.send(ClientOutgoing::Close(code, reason.to_string()));
                    close_code = code;
                    break;
                }
            }
            Message::Close(frame) => {
                if let Some(cf) = frame {
                    close_code = sanitize_close_code(Some(cf.code));
                    close_text = cf.reason.to_string();
                }
                break;
            }
            Message::Ping(_) | Message::Pong(_) => {}
        }
    }

    if let Some(agent) = client.current_agent() {
        agent.clients.lock().unwrap().remove(&id);
        if !client.agent_closed.load(Ordering::SeqCst) {
            agent.send_json(&json!({
                "t": "wclose",
                "id": id,
                "code": sanitize_close_code(Some(close_code)),
                "reason": close_reason(&close_text, 120),
            }));
        }
    } else {
        state.remove_parked_client(&token_hash, &id);
    }

    drop(to_client_tx);
    let _ = writer.await;
}

async fn handle_client_http(
    state: Arc<AppState>,
    req: Request,
    token_hash: String,
    target_path: String,
) -> Response {
    let Some(agent) = state.get_agent(&token_hash) else {
        return offline_response();
    };

    if state.config.max_requests_per_agent > 0
        && agent.pending_http.lock().unwrap().len() >= state.config.max_requests_per_agent
    {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "error": "Too many concurrent requests to this desktop" }),
        );
    }

    let (parts, body) = req.into_parts();
    let method = parts.method.as_str().to_string();

    let mut req_headers: HashMap<String, String> = HashMap::new();
    for (k, v) in parts.headers.iter() {
        let lower = k.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "connection" | "content-length" | "accept-encoding" | "transfer-encoding"
        ) || lower.starts_with("x-shiro-tunnel")
            || lower.starts_with("cf-")
        {
            continue;
        }
        if let Ok(val) = v.to_str() {
            req_headers.insert(lower, val.to_string());
        }
    }

    let id = state.next_id("h");
    let streaming = agent.proto >= 2 && !body.is_end_stream();

    let (body_b64, stream_body): (Option<String>, Option<Body>) = if !streaming {
        let collected = match body.collect().await {
            Ok(c) => c.to_bytes(),
            Err(_) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "Failed to read request body" }),
                );
            }
        };
        if collected.len() > MAX_BODY_PROTO1 {
            return json_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({ "error": "Request body too large" }),
            );
        }
        let b64 = if collected.is_empty() {
            None
        } else {
            Some(b64_encode(&collected))
        };
        (b64, None)
    } else {
        (None, Some(body))
    };

    let (entry, head_rx, body_rx) = PendingHttp::new(state.config.body_window);
    {
        let mut pending = agent.pending_http.lock().unwrap();
        if state.config.max_requests_per_agent > 0
            && pending.len() >= state.config.max_requests_per_agent
        {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({ "error": "Too many concurrent requests to this desktop" }),
            );
        }
        pending.insert(id.clone(), entry.clone());
    }

    let mut hreq = json!({
        "t": "hreq",
        "id": id,
        "method": method,
        "path": target_path,
        "headers": req_headers,
    });
    if let Some(b) = body_b64 {
        hreq["b"] = Value::String(b);
    }
    if streaming {
        hreq["stream"] = Value::Bool(true);
    }

    if !agent.send_json(&hreq) {
        agent.pending_http.lock().unwrap().remove(&id);
        return json_response(
            StatusCode::BAD_GATEWAY,
            json!({ "error": "Desktop disconnected from relay" }),
        );
    }

    if let Some(req_body) = stream_body {
        let pump_agent = agent.clone();
        let pump_entry = entry.clone();
        let pump_id = id.clone();
        let max_body = state.config.max_body_bytes;
        let stall_ms = state.config.stall_timeout_ms;
        tokio::spawn(async move {
            pump_request_body(pump_agent, pump_entry, pump_id, req_body, max_body, stall_ms).await;
        });
    } else {
        arm_head_timer(agent.clone(), entry.clone(), id.clone());
    }

    let head = match head_rx.await {
        Ok(h) => h,
        Err(_) => {
            agent.pending_http.lock().unwrap().remove(&id);
            return json_response(
                StatusCode::BAD_GATEWAY,
                json!({ "error": "Desktop disconnected from relay" }),
            );
        }
    };

    if let Some(err_msg) = head.error {
        agent.pending_http.lock().unwrap().remove(&id);
        let status = StatusCode::from_u16(head.status).unwrap_or(StatusCode::BAD_GATEWAY);
        return json_response(status, json!({ "error": err_msg }));
    }

    entry.headers_sent.store(true, Ordering::SeqCst);

    let status = StatusCode::from_u16(head.status).unwrap_or(StatusCode::OK);
    let mut builder = Response::builder().status(status);
    for (k, v) in head.headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "connection" | "keep-alive" | "transfer-encoding" | "content-length"
        ) {
            continue;
        }
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            builder = builder.header(name, val);
        }
    }

    if status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED {
        agent.pending_http.lock().unwrap().remove(&id);
        return builder.body(Body::empty()).unwrap();
    }

    let stream = ResponseBodyStream {
        rx: body_rx,
        agent: agent.clone(),
        id,
        completed: false,
    };
    builder.body(Body::from_stream(stream)).unwrap()
}

fn arm_head_timer(agent: Arc<AgentEntry>, entry: Arc<PendingHttp>, id: String) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(HEAD_TIMEOUT_MS)).await;
        if !entry.headers_sent.load(Ordering::SeqCst)
            && !entry.cancelled.load(Ordering::SeqCst)
        {
            let still_present = agent
                .pending_http
                .lock()
                .unwrap()
                .remove(&id)
                .is_some();
            if still_present {
                agent.send_text(format_hcancel(&id));
                entry.fail(504, "Desktop did not respond in time".to_string());
            }
        }
    });
}

async fn pump_request_body(
    agent: Arc<AgentEntry>,
    entry: Arc<PendingHttp>,
    id: String,
    mut body: Body,
    max_body: usize,
    stall_ms: u64,
) {
    let mut total_size: usize = 0;

    while let Some(frame_res) = body.frame().await {
        if entry.cancelled.load(Ordering::SeqCst) {
            return;
        }
        let frame = match frame_res {
            Ok(f) => f,
            Err(_) => {
                agent.pending_http.lock().unwrap().remove(&id);
                agent.send_text(format_hcancel(&id));
                entry.fail(400, "Failed to read request body".to_string());
                return;
            }
        };
        let Ok(chunk) = frame.into_data() else {
            continue;
        };
        if chunk.is_empty() {
            continue;
        }
        total_size = total_size.saturating_add(chunk.len());
        if total_size > max_body {
            agent.pending_http.lock().unwrap().remove(&id);
            agent.send_text(format_hcancel(&id));
            entry.fail(413, "Request body too large".to_string());
            return;
        }

        for slice in chunk.chunks(BODY_SLICE) {
            loop {
                if entry.cancelled.load(Ordering::SeqCst) {
                    return;
                }
                let has_credit = *entry.credit.lock().unwrap() > 0;
                if has_credit {
                    break;
                }
                let notified = entry.credit_notify.notified();
                if stall_ms > 0 {
                    if tokio::time::timeout(Duration::from_millis(stall_ms), notified)
                        .await
                        .is_err()
                    {
                        agent.pending_http.lock().unwrap().remove(&id);
                        agent.send_text(format_hcancel(&id));
                        entry.fail(504, "Desktop stopped reading the request body".to_string());
                        return;
                    }
                } else {
                    notified.await;
                }
            }

            if entry.cancelled.load(Ordering::SeqCst) {
                return;
            }
            let Ok(encoded) = crate::protocol::encode_binary(BIN_HBODY, &id, slice) else {
                return;
            };
            if !agent.send_binary(encoded) {
                agent.pending_http.lock().unwrap().remove(&id);
                entry.fail(502, "Desktop disconnected from relay".to_string());
                return;
            }
            let mut guard = entry.credit.lock().unwrap();
            *guard -= slice.len() as i64;
        }
    }

    if entry.cancelled.load(Ordering::SeqCst) {
        return;
    }
    agent.send_text(format_hreqend(&id));
    if !entry.headers_sent.load(Ordering::SeqCst) {
        arm_head_timer(agent, entry, id);
    }
}

struct ResponseBodyStream {
    rx: mpsc::UnboundedReceiver<Result<Bytes, String>>,
    agent: Arc<AgentEntry>,
    id: String,
    completed: bool,
}

impl Stream for ResponseBodyStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        match self.rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(Ok(bytes))) => std::task::Poll::Ready(Some(Ok(bytes))),
            std::task::Poll::Ready(Some(Err(msg))) => {
                self.completed = true;
                std::task::Poll::Ready(Some(Err(std::io::Error::other(msg))))
            }
            std::task::Poll::Ready(None) => {
                self.completed = true;
                std::task::Poll::Ready(None)
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl Drop for ResponseBodyStream {
    fn drop(&mut self) {
        if !self.completed {
            self.agent.cancel_http(&self.id);
        }
    }
}
