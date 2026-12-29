use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as B64_STD, Engine as _};
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha1::Sha1;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as TMsg;
use tokio_tungstenite::connect_async;

use shiro_relay_server::auth::{sign_hs256_jwt, AuthConfig};
use shiro_relay_server::build_router;
use shiro_relay_server::protocol::{
    b64_decode, b64_encode, decode_binary, encode_binary, sha256_hex, BIN_HBODY, BIN_HCHUNK,
    BIN_WBIN, BIN_WTEXT,
};
use shiro_relay_server::state::{AppState, RelayConfig};
use shiro_relay_server::turn::TurnConfig;

type HmacSha1 = Hmac<Sha1>;

async fn spawn_server(config: RelayConfig) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let state: Arc<AppState> = AppState::new(config);
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, handle)
}

async fn next_json(
    ws: &mut (impl StreamExt<Item = Result<TMsg, tokio_tungstenite::tungstenite::Error>> + Unpin),
) -> Value {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("timeout waiting for json ws frame")
            .expect("ws stream ended")
            .expect("ws error");
        match msg {
            TMsg::Text(t) => return serde_json::from_str(&t).expect("valid json"),
            TMsg::Ping(_) | TMsg::Pong(_) => continue,
            other => panic!("expected text JSON frame, got {other:?}"),
        }
    }
}

async fn next_binary(
    ws: &mut (impl StreamExt<Item = Result<TMsg, tokio_tungstenite::tungstenite::Error>> + Unpin),
) -> Vec<u8> {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("timeout waiting for binary ws frame")
            .expect("ws stream ended")
            .expect("ws error");
        match msg {
            TMsg::Binary(b) => return b.to_vec(),
            TMsg::Ping(_) | TMsg::Pong(_) => continue,
            other => panic!("expected binary frame, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn test_healthz_and_root_and_agent_count() {
    let cfg = RelayConfig {
        turn: TurnConfig {
            provider: "coturn".into(),
            urls: vec!["turn:turn.test:3478?transport=udp".into()],
            secret: Some("turn-secret".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    let (addr, server) = spawn_server(cfg).await;
    let http = reqwest::Client::new();

    let root = http
        .get(format!("http://{addr}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(root.status(), 200);
    assert!(root.text().await.unwrap().contains("Shiro relay 2.0.0"));

    let health: Value = http
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["ok"], true);
    assert_eq!(health["service"], "shiro-relay");
    assert_eq!(health["edition"], "rust");
    assert_eq!(health["version"], "2.0.0");
    assert_eq!(health["protocol"], 4);
    assert_eq!(health["authRequired"], false);
    assert_eq!(health["turnEnabled"], true);
    assert_eq!(health["pushEnabled"], false);
    assert_eq!(health["agents"], 0);

    // Connect an agent and verify agents count increments to 1
    let token = "test-agent-token-0123456789abcdef";
    let th = sha256_hex(token);
    let (mut agent_ws, _) = connect_async(format!("ws://{addr}/agent?th={th}"))
        .await
        .unwrap();
    agent_ws
        .send(TMsg::Text(
            json!({ "t": "register", "tokenHash": th, "proto": 4 }).to_string().into(),
        ))
        .await
        .unwrap();
    let reg = next_json(&mut agent_ws).await;
    assert_eq!(reg["t"], "registered");
    assert_eq!(reg["proto"], 4);
    assert!(reg["window"].as_u64().unwrap() >= 65536);

    let health2: Value = http
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health2["agents"], 1);

    let _ = agent_ws.close(None).await;
    server.abort();
}

#[tokio::test]
async fn test_auth_registration_key_4003_and_bad_hash_4002() {
    let cfg = RelayConfig {
        auth: AuthConfig {
            registration_key: Some("secret-reg-key".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    let (addr, server) = spawn_server(cfg).await;
    let th = sha256_hex("reg-key-test-token-1234567890");

    // 1. Bad registration key -> error + close 4003
    let (mut ws_bad, _) = connect_async(format!("ws://{addr}/agent")).await.unwrap();
    ws_bad
        .send(TMsg::Text(
            json!({ "t": "register", "tokenHash": th, "key": "wrong", "proto": 4 })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let err = next_json(&mut ws_bad).await;
    assert_eq!(err["t"], "error");
    let close = ws_bad.next().await.unwrap().unwrap();
    match close {
        TMsg::Close(Some(cf)) => assert_eq!(u16::from(cf.code), 4003),
        other => panic!("expected Close(4003), got {other:?}"),
    }

    // 2. Bad token hash -> error + close 4002
    let (mut ws_hash, _) = connect_async(format!("ws://{addr}/agent")).await.unwrap();
    ws_hash
        .send(TMsg::Text(
            json!({ "t": "register", "tokenHash": "not-hex", "key": "secret-reg-key" })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let err2 = next_json(&mut ws_hash).await;
    assert_eq!(err2["t"], "error");
    let close2 = ws_hash.next().await.unwrap().unwrap();
    match close2 {
        TMsg::Close(Some(cf)) => assert_eq!(u16::from(cf.code), 4002),
        other => panic!("expected Close(4002), got {other:?}"),
    }

    // 3. Valid key registers cleanly
    let (mut ws_ok, _) = connect_async(format!("ws://{addr}/agent")).await.unwrap();
    ws_ok
        .send(TMsg::Text(
            json!({ "t": "register", "tokenHash": th, "key": "secret-reg-key", "proto": 4 })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let reg = next_json(&mut ws_ok).await;
    assert_eq!(reg["t"], "registered");
    assert_eq!(reg["proto"], 4);

    server.abort();
}

#[tokio::test]
async fn test_auth_jwt_4401_audiences_and_revocation() {
    let secret = "jwt-signing-secret-123";
    let cfg = RelayConfig {
        auth: AuthConfig {
            token_secret: Some(secret.into()),
            revoked_sub: HashSet::from(["revoked-user".into()]),
            revoked_jti: HashSet::from(["revoked-id".into()]),
            ..Default::default()
        },
        ..Default::default()
    };
    let (addr, server) = spawn_server(cfg).await;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let th1 = sha256_hex("jwt-token-one-1234567890");
    let th2 = sha256_hex("jwt-token-two-1234567890");

    // 1. Revoked JTI -> 4401
    let bad_jwt = sign_hs256_jwt(
        secret,
        &json!({ "sub": "alice", "aud": "shiro-relay", "jti": "revoked-id", "exp": now + 300 }),
    );
    let (mut ws_rev, _) = connect_async(format!("ws://{addr}/agent")).await.unwrap();
    ws_rev
        .send(TMsg::Text(
            json!({ "t": "register", "tokenHash": th1, "key": bad_jwt, "proto": 4 })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    assert_eq!(next_json(&mut ws_rev).await["t"], "error");
    match ws_rev.next().await.unwrap().unwrap() {
        TMsg::Close(Some(cf)) => assert_eq!(u16::from(cf.code), 4401),
        other => panic!("expected Close(4401), got {other:?}"),
    }

    // 2. Valid aud="shiro-relay" succeeds
    let shiro_jwt = sign_hs256_jwt(
        secret,
        &json!({ "sub": "alice", "aud": "shiro-relay", "jti": "ok-1", "exp": now + 300 }),
    );
    let (mut ws1, _) = connect_async(format!("ws://{addr}/agent")).await.unwrap();
    ws1.send(TMsg::Text(
        json!({ "t": "register", "tokenHash": th1, "key": shiro_jwt, "proto": 3 })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let reg1 = next_json(&mut ws1).await;
    assert_eq!(reg1["t"], "registered");
    assert_eq!(reg1["proto"], 3);

    // 3. Valid aud="shiro-relay" with proto 4 also succeeds
    let shiro_jwt_2 = sign_hs256_jwt(
        secret,
        &json!({ "sub": "bob", "aud": "shiro-relay", "exp": now + 300 }),
    );
    let (mut ws2, _) = connect_async(format!("ws://{addr}/agent")).await.unwrap();
    ws2.send(TMsg::Text(
        json!({ "t": "register", "tokenHash": th2, "key": shiro_jwt_2, "proto": 4 })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let reg2 = next_json(&mut ws2).await;
    assert_eq!(reg2["t"], "registered");
    assert_eq!(reg2["proto"], 4);

    server.abort();
}

#[tokio::test]
async fn test_agent_replacement_4000_and_proto1_3_4() {
    let (addr, server) = spawn_server(RelayConfig::default()).await;
    let th = sha256_hex("replacement-token-0123456789");

    // Agent 1 registers with proto 1
    let (mut ws1, _) = connect_async(format!("ws://{addr}/agent")).await.unwrap();
    ws1.send(TMsg::Text(
        json!({ "t": "register", "tokenHash": th, "proto": 1 })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let r1 = next_json(&mut ws1).await;
    assert_eq!(r1["proto"], 1);
    assert!(r1.get("window").is_none());

    // Agent 2 replaces Agent 1 with proto 4
    let (mut ws2, _) = connect_async(format!("ws://{addr}/agent")).await.unwrap();
    ws2.send(TMsg::Text(
        json!({ "t": "register", "tokenHash": th, "proto": 4 })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let r2 = next_json(&mut ws2).await;
    assert_eq!(r2["proto"], 4);
    assert!(r2["window"].as_u64().unwrap() > 0);

    // Agent 1 receives Close(4000)
    let close = tokio::time::timeout(Duration::from_secs(5), ws1.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    match close {
        TMsg::Close(Some(cf)) => assert_eq!(u16::from(cf.code), 4000),
        other => panic!("expected Close(4000), got {other:?}"),
    }

    server.abort();
}

#[tokio::test]
async fn test_ws_bridging_proto4_wbin_wtext_and_proto1_wmsg() {
    let (addr, server) = spawn_server(RelayConfig::default()).await;

    // --- Part A: Proto 4 binary WBIN/WTEXT over /c/<token>/__shiro_e2e__ ---
    let tok4 = "shiro-e2e-proto4-token-1234567890";
    let th4 = sha256_hex(tok4);
    let (mut agent4, _) = connect_async(format!("ws://{addr}/agent?th={th4}"))
        .await
        .unwrap();
    agent4
        .send(TMsg::Text(
            json!({ "t": "register", "tokenHash": th4, "proto": 4 })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    assert_eq!(next_json(&mut agent4).await["proto"], 4);

    let (mut client4, _) = connect_async(format!("ws://{addr}/c/{tok4}/__shiro_e2e__"))
        .await
        .unwrap();

    // Send a binary message BEFORE wopened to test pre-open queue
    let pre_payload = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02];
    client4
        .send(TMsg::Binary(pre_payload.clone().into()))
        .await
        .unwrap();

    let wopen = next_json(&mut agent4).await;
    assert_eq!(wopen["t"], "wopen");
    assert_eq!(wopen["path"], "/__shiro_e2e__");
    let wid = wopen["id"].as_str().unwrap().to_string();

    // Agent sends wopened -> queued WBIN frame arrives
    agent4
        .send(TMsg::Text(
            json!({ "t": "wopened", "id": wid }).to_string().into(),
        ))
        .await
        .unwrap();
    let bin_from_client = next_binary(&mut agent4).await;
    let (kind, id, data) = decode_binary(&bin_from_client).unwrap();
    assert_eq!(kind, BIN_WBIN);
    assert_eq!(id, wid);
    assert_eq!(data, pre_payload.as_slice());

    // Agent sends WBIN + WTEXT back to client and expects proto-4 acks
    let reply_bin = vec![1, 2, 3, 4, 5, 6, 7, 8];
    agent4
        .send(TMsg::Binary(
            encode_binary(BIN_WBIN, &wid, &reply_bin).unwrap().into(),
        ))
        .await
        .unwrap();
    agent4
        .send(TMsg::Binary(
            encode_binary(BIN_WTEXT, &wid, b"hello shiro")
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();

    let got_bin = next_binary(&mut client4).await;
    assert_eq!(got_bin, reply_bin);
    let got_txt = match client4.next().await.unwrap().unwrap() {
        TMsg::Text(t) => t.to_string(),
        other => panic!("expected text, got {other:?}"),
    };
    assert_eq!(got_txt, "hello shiro");

    // Verify agent received ack frames summing to reply_bin.len() + 11
    let ack1 = next_json(&mut agent4).await;
    assert_eq!(ack1["t"], "ack");
    assert_eq!(ack1["id"], wid);
    let ack2 = next_json(&mut agent4).await;
    assert_eq!(ack2["t"], "ack");
    assert_eq!(
        ack1["n"].as_u64().unwrap() + ack2["n"].as_u64().unwrap(),
        (reply_bin.len() + "hello shiro".len()) as u64
    );

    // Push frame returns unsupported: true when push keys unset
    agent4
        .send(TMsg::Text(
            json!({ "t": "push", "id": "p-1", "notifications": [] })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let pushed = next_json(&mut agent4).await;
    assert_eq!(pushed["t"], "pushed");
    assert_eq!(pushed["id"], "p-1");
    assert_eq!(pushed["unsupported"], true);

    // --- Part B: Proto 1 JSON wmsg (b & s) over /c/<token>/__shiro_e2e__ ---
    let tok1 = "shiro-e2e-proto1-token-1234567890";
    let th1 = sha256_hex(tok1);
    let (mut agent1, _) = connect_async(format!("ws://{addr}/agent")).await.unwrap();
    agent1
        .send(TMsg::Text(
            json!({ "t": "register", "tokenHash": th1, "proto": 1 })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    assert_eq!(next_json(&mut agent1).await["proto"], 1);

    let (mut client1, _) = connect_async(format!("ws://{addr}/c/{tok1}/__shiro_e2e__"))
        .await
        .unwrap();
    let wopen1 = next_json(&mut agent1).await;
    assert_eq!(wopen1["path"], "/__shiro_e2e__");
    let wid1 = wopen1["id"].as_str().unwrap().to_string();
    agent1
        .send(TMsg::Text(
            json!({ "t": "wopened", "id": wid1 }).to_string().into(),
        ))
        .await
        .unwrap();

    client1
        .send(TMsg::Binary(vec![9, 8, 7].into()))
        .await
        .unwrap();
    client1
        .send(TMsg::Text("ping-proto1".into()))
        .await
        .unwrap();

    let wmsg_b = next_json(&mut agent1).await;
    assert_eq!(wmsg_b["t"], "wmsg");
    assert_eq!(b64_decode(wmsg_b["b"].as_str().unwrap()), vec![9, 8, 7]);
    let wmsg_s = next_json(&mut agent1).await;
    assert_eq!(wmsg_s["t"], "wmsg");
    assert_eq!(wmsg_s["s"], "ping-proto1");

    // Agent replies with JSON wmsg b & s
    agent1
        .send(TMsg::Text(
            json!({ "t": "wmsg", "id": wid1, "b": b64_encode(&[4, 5, 6]) })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    agent1
        .send(TMsg::Text(
            json!({ "t": "wmsg", "id": wid1, "s": "pong-proto1" })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    assert_eq!(next_binary(&mut client1).await, vec![4, 5, 6]);
    match client1.next().await.unwrap().unwrap() {
        TMsg::Text(t) => assert_eq!(t.as_str(), "pong-proto1"),
        other => panic!("expected text, got {other:?}"),
    }

    server.abort();
}

#[tokio::test]
async fn test_resume_grace_flushes_parked_messages() {
    let (addr, server) = spawn_server(RelayConfig::default()).await;
    let tok = "resume-grace-token-0123456789abcd";
    let th = sha256_hex(tok);

    let (mut agent1, _) = connect_async(format!("ws://{addr}/agent?th={th}"))
        .await
        .unwrap();
    agent1
        .send(TMsg::Text(
            json!({ "t": "register", "tokenHash": th, "proto": 4, "resume": [] })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let reg1 = next_json(&mut agent1).await;
    assert_eq!(reg1["resumed"], json!([]));

    let (mut client, _) = connect_async(format!("ws://{addr}/c/{tok}/__shiro_e2e__"))
        .await
        .unwrap();
    let wopen = next_json(&mut agent1).await;
    let wid = wopen["id"].as_str().unwrap().to_string();
    agent1
        .send(TMsg::Text(
            json!({ "t": "wopened", "id": wid }).to_string().into(),
        ))
        .await
        .unwrap();

    // Agent 1 drops abruptly
    drop(agent1);
    tokio::time::sleep(Duration::from_millis(60)).await;

    // Client sends a message while agent is disconnected (gets parked)
    client
        .send(TMsg::Binary(vec![0xAA, 0xBB, 0xCC].into()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Agent 2 reconnects and resumes wid
    let (mut agent2, _) = connect_async(format!("ws://{addr}/agent?th={th}"))
        .await
        .unwrap();
    agent2
        .send(TMsg::Text(
            json!({ "t": "register", "tokenHash": th, "proto": 4, "resume": [wid] })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let reg2 = next_json(&mut agent2).await;
    assert_eq!(reg2["t"], "registered");
    assert_eq!(reg2["resumed"], json!([wid]));

    // Parked binary frame arrives right after registered
    let flushed = next_binary(&mut agent2).await;
    let (kind, id, data) = decode_binary(&flushed).unwrap();
    assert_eq!(kind, BIN_WBIN);
    assert_eq!(id, wid);
    assert_eq!(data, &[0xAA, 0xBB, 0xCC]);

    // Agent 2 sends a reply and client still receives it!
    agent2
        .send(TMsg::Binary(
            encode_binary(BIN_WTEXT, &wid, b"resumed-ok").unwrap().into(),
        ))
        .await
        .unwrap();
    match client.next().await.unwrap().unwrap() {
        TMsg::Text(t) => assert_eq!(t.as_str(), "resumed-ok"),
        other => panic!("expected text, got {other:?}"),
    }

    server.abort();
}

#[tokio::test]
async fn test_http_tunneling_proto4_streaming_and_offline_502() {
    let (addr, server) = spawn_server(RelayConfig::default()).await;
    let http = reqwest::Client::new();

    // Offline desktop -> 502 with x-shiro-tunnel-offline: 1
    let offline = http
        .get(format!(
            "http://{addr}/c/offline-token-0123456789abcdef/ping"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(offline.status(), 502);
    assert_eq!(
        offline
            .headers()
            .get("x-shiro-tunnel-offline")
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );

    // Register proto 4 agent
    let tok = "http-tunnel-token-0123456789abcdef";
    let th = sha256_hex(tok);
    let (mut agent, _) = connect_async(format!("ws://{addr}/agent?th={th}"))
        .await
        .unwrap();
    agent
        .send(TMsg::Text(
            json!({ "t": "register", "tokenHash": th, "proto": 4 })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    assert_eq!(next_json(&mut agent).await["proto"], 4);

    // Spawn HTTP POST request with body
    let req_task = tokio::spawn({
        let http = http.clone();
        async move {
            http.post(format!("http://{addr}/c/{tok}/api/echo?mode=fast"))
                .header("x-custom-in", "yes")
                .body("streamed-upload-payload")
                .send()
                .await
                .unwrap()
        }
    });

    let hreq = next_json(&mut agent).await;
    assert_eq!(hreq["t"], "hreq");
    assert_eq!(hreq["method"], "POST");
    assert_eq!(hreq["path"], "/api/echo?mode=fast");
    assert_eq!(hreq["headers"]["x-custom-in"], "yes");
    assert_eq!(hreq["stream"], true);
    let hid = hreq["id"].as_str().unwrap().to_string();

    // Collect HBODY until hreqend
    let mut uploaded = Vec::new();
    loop {
        let msg = agent.next().await.unwrap().unwrap();
        match msg {
            TMsg::Binary(b) => {
                let (kind, id, data) = decode_binary(&b).unwrap();
                assert_eq!(kind, BIN_HBODY);
                assert_eq!(id, hid);
                uploaded.extend_from_slice(data);
                agent
                    .send(TMsg::Text(
                        json!({ "t": "hack", "id": hid, "n": data.len() })
                            .to_string()
                            .into(),
                    ))
                    .await
                    .unwrap();
            }
            TMsg::Text(t) => {
                let v: Value = serde_json::from_str(&t).unwrap();
                assert_eq!(v["t"], "hreqend");
                assert_eq!(v["id"], hid);
                break;
            }
            other => panic!("unexpected frame during upload: {other:?}"),
        }
    }
    assert_eq!(uploaded, b"streamed-upload-payload");

    // Agent responds with hres + binary HCHUNK + hend
    agent
        .send(TMsg::Text(
            json!({
                "t": "hres",
                "id": hid,
                "status": 201,
                "headers": {
                    "content-type": "text/plain",
                    "set-cookie": ["a=1", "b=2"]
                }
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    agent
        .send(TMsg::Binary(
            encode_binary(BIN_HCHUNK, &hid, b"echo:").unwrap().into(),
        ))
        .await
        .unwrap();
    agent
        .send(TMsg::Binary(
            encode_binary(BIN_HCHUNK, &hid, &uploaded).unwrap().into(),
        ))
        .await
        .unwrap();
    agent
        .send(TMsg::Text(
            json!({ "t": "hend", "id": hid }).to_string().into(),
        ))
        .await
        .unwrap();

    let resp = req_task.await.unwrap();
    assert_eq!(resp.status(), 201);
    let cookies: Vec<&str> = resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(cookies, vec!["a=1", "b=2"]);
    assert_eq!(resp.text().await.unwrap(), "echo:streamed-upload-payload");

    // Agent received proto-4 acks for HCHUNK bytes
    let ack1 = next_json(&mut agent).await;
    let ack2 = next_json(&mut agent).await;
    assert_eq!(ack1["t"], "ack");
    assert_eq!(ack2["t"], "ack");
    assert_eq!(
        ack1["n"].as_u64().unwrap() + ack2["n"].as_u64().unwrap(),
        ("echo:".len() + uploaded.len()) as u64
    );

    server.abort();
}

#[tokio::test]
async fn test_turn_endpoint_bearer_and_live_tunnel_token() {
    let turn_secret = "coturn-static-secret-xyz";
    let cfg = RelayConfig {
        auth: AuthConfig {
            registration_key: Some("reg-turn-key".into()),
            ..Default::default()
        },
        turn: TurnConfig {
            provider: "coturn".into(),
            urls: vec![
                "stun:turn.example.com:3478".into(),
                "turn:turn.example.com:3478?transport=udp".into(),
            ],
            secret: Some(turn_secret.into()),
            ttl: 3600,
            ..Default::default()
        },
        ..Default::default()
    };
    let (addr, server) = spawn_server(cfg).await;
    let http = reqwest::Client::new();

    // GET /turn -> 405
    assert_eq!(
        http.get(format!("http://{addr}/turn"))
            .send()
            .await
            .unwrap()
            .status(),
        405
    );

    // Unauthenticated POST /turn -> 401
    assert_eq!(
        http.post(format!("http://{addr}/turn"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Valid Authorization: Bearer <registration_key> -> 200 with valid HMAC-SHA1 credential
    let res_bearer = http
        .post(format!("http://{addr}/turn"))
        .header("Authorization", "Bearer reg-turn-key")
        .send()
        .await
        .unwrap();
    assert_eq!(res_bearer.status(), 200);
    let body: Value = res_bearer.json().await.unwrap();
    assert_eq!(body["ttl"], 3600);
    let server_obj = &body["iceServers"][0];
    let username = server_obj["username"].as_str().unwrap();
    let credential = server_obj["credential"].as_str().unwrap();
    let mut mac = HmacSha1::new_from_slice(turn_secret.as_bytes()).unwrap();
    mac.update(username.as_bytes());
    assert_eq!(credential, B64_STD.encode(mac.finalize().into_bytes()));

    // Unknown X-Shiro-Token -> 401
    assert_eq!(
        http.post(format!("http://{addr}/turn"))
            .header("X-Shiro-Token", "offline-token-does-not-exist")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Register a live agent and authenticate POST /turn via X-Shiro-Token
    let live_tok = "live-turn-proof-token-0123456789";
    let live_th = sha256_hex(live_tok);
    let (mut agent, _) = connect_async(format!("ws://{addr}/agent?th={live_th}"))
        .await
        .unwrap();
    agent
        .send(TMsg::Text(
            json!({ "t": "register", "tokenHash": live_th, "key": "reg-turn-key", "proto": 4 })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    assert_eq!(next_json(&mut agent).await["t"], "registered");

    let res_tunnel = http
        .post(format!("http://{addr}/turn"))
        .header("X-Shiro-Token", live_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(res_tunnel.status(), 200);
    let tunnel_body: Value = res_tunnel.json().await.unwrap();
    assert_eq!(tunnel_body["iceServers"][0]["urls"][1], "turn:turn.example.com:3478?transport=udp");

    server.abort();
}

#[tokio::test]
async fn test_http_proto1_base64_204_herr_and_turn_jwt_404() {
    // 1. Proto 1 HTTP POST (base64 body), 204 No Content, and herr -> 502
    let (addr, server) = spawn_server(RelayConfig::default()).await;
    let http = reqwest::Client::new();
    let tok = "http-proto1-token-0123456789abcdef";
    let th = sha256_hex(tok);
    let (mut agent, _) = connect_async(format!("ws://{addr}/agent")).await.unwrap();
    agent
        .send(TMsg::Text(
            json!({ "t": "register", "tokenHash": th, "proto": 1 })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    assert_eq!(next_json(&mut agent).await["proto"], 1);

    let post_task = tokio::spawn({
        let http = http.clone();
        async move {
            http.post(format!("http://{addr}/c/{tok}/submit"))
                .body("hello-proto1")
                .send()
                .await
                .unwrap()
        }
    });
    let hreq = next_json(&mut agent).await;
    assert_eq!(hreq["t"], "hreq");
    assert!(hreq.get("stream").is_none());
    assert_eq!(b64_decode(hreq["b"].as_str().unwrap()), b"hello-proto1");
    let hid = hreq["id"].as_str().unwrap().to_string();
    agent
        .send(TMsg::Text(
            json!({ "t": "hres", "id": hid, "status": 204, "headers": {} })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    assert_eq!(post_task.await.unwrap().status(), 204);

    // herr before headers -> 502
    let err_task = tokio::spawn({
        let http = http.clone();
        async move {
            http.get(format!("http://{addr}/c/{tok}/boom"))
                .send()
                .await
                .unwrap()
        }
    });
    let hreq2 = next_json(&mut agent).await;
    let hid2 = hreq2["id"].as_str().unwrap().to_string();
    agent
        .send(TMsg::Text(
            json!({ "t": "herr", "id": hid2, "message": "upstream failed" })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let err_resp = err_task.await.unwrap();
    assert_eq!(err_resp.status(), 502);
    assert!(err_resp.text().await.unwrap().contains("upstream failed"));
    server.abort();

    // 2. TURN unconfigured with valid JWT bearer -> 404 (not 401!)
    let jwt_secret = "turn-jwt-secret-456";
    let cfg_no_turn = RelayConfig {
        auth: AuthConfig {
            token_secret: Some(jwt_secret.into()),
            ..Default::default()
        },
        ..Default::default()
    };
    let (addr2, server2) = spawn_server(cfg_no_turn).await;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let jwt = sign_hs256_jwt(
        jwt_secret,
        &json!({ "sub": "carol", "aud": "shiro-relay", "exp": now + 300 }),
    );
    let res404 = http
        .post(format!("http://{addr2}/turn"))
        .header("Authorization", format!("Bearer {jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(res404.status(), 404);
    server2.abort();
}
