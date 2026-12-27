# Shiro Relay Wire Protocol (v1–v4)

Both editions — **Cloudflare Workers (TypeScript)** and **Standalone Server (Rust)** — implement the exact same reverse-tunnel wire protocol. The relay is completely blind to payloads above this layer: Shiro's end-to-end encrypted sessions (signed HPKE envelopes) ride inside bridged WebSockets as opaque bytes.

```text
desktop (agent) ──WSS /agent?th=<tokenHash>──▶ relay ◀── HTTPS/WSS /c/<token>/… ── phone (client)
```

## Protocol Versions

| Offered `proto` | Negotiated | Capabilities |
| --- | --- | --- |
| none / `1` | `1` | JSON text frames only (`hreq`/`hres`/`hchunk`/`wmsg` with base64 `b` or text `s`) |
| `2` | `2` | Binary framing (`HCHUNK=1`, `HBODY=2`, `WBIN=3`, `WTEXT=4`) + streamed request bodies with `hack` credit |
| `3` | `3` | Per-stream downstream credit (`window` advertised in `registered`, batched `ack` frames) |
| `4` | `4` | Shiro protocol 4: retains v3 binary framing, `window`, `ack`, and `resume`; supports `/__shiro_e2e__` and `/__alma_e2e__` |

Set `RELAY_PROTOCOL=1|2|3|4` to cap the maximum protocol advertised by a relay.

## Addressing

- Desktops register with `tokenHash = sha256_hex(token)` (64 lowercase hex characters). The relay stores only the hash in memory.
- Clients connect to `/c/<token>/…` where `<token>` matches `[A-Za-z0-9_-]{16,128}`. The relay computes `sha256_hex(token)` to locate the registered agent.
- `?th=<tokenHash>` on `GET /agent` allows Cloudflare Workers to route directly to the desktop's Durable Object before the first WebSocket frame arrives.

## Agent Control Frames (JSON)

| Direction | Frame | Meaning |
| --- | --- | --- |
| agent → relay | `{t:'register', tokenHash, key?, proto?, resume?, name?, ver?}` | First frame (within 10 s). `key` is the registration key or JWT when gated. |
| relay → agent | `{t:'registered', proto, window?, resumed?}` | Registration accepted (`window` on proto ≥ 3, `resumed` when `resume` array was provided). |
| relay → agent | `{t:'error', message}` + close | `4002` bad/mismatched tokenHash, `4003` bad registration key, `4401` bad/expired/revoked JWT or timeout. |
| relay → agent | close `4000` | Another agent registered the same `tokenHash`. |
| relay → agent | `{t:'hreq', id, method, path, headers, b?, stream?}` | Tunneled HTTP request (`stream: true` on proto ≥ 2 with body). |
| relay → agent | `{t:'hreqend', id}` / `{t:'hcancel', id}` | End of streamed request body, or client cancelled request. |
| agent → relay | `{t:'hack', id, n}` | Desktop consumed `n` request body bytes. |
| agent → relay | `{t:'hres', id, status, headers}` | HTTP response head (must arrive within 120 s). |
| agent → relay | `{t:'hchunk', id, b}` | Base64 HTTP response body chunk (proto 1 or fallback). |
| agent → relay | `{t:'hend', id}` / `{t:'herr', id, message}` | HTTP response complete or upstream error. |
| relay → agent | `{t:'wopen', id, path}` | Client opened a WebSocket (e.g. `/__shiro_e2e__` or `/__alma_e2e__`). |
| agent → relay | `{t:'wopened', id}` / `{t:'werr', id, message}` | Desktop accepted or rejected the bridged WebSocket (pre-open messages queued up to 4 MiB). |
| both | `{t:'wmsg', id, s}` / `{t:'wmsg', id, b}` | Text or base64 binary WebSocket message (proto 1 or fallback). |
| both | `{t:'wclose', id, code?, reason?}` | Close bridged WebSocket (reasons truncated cleanly at ≤ 120 UTF-8 bytes). |
| relay → agent | `{t:'ack', id, n}` | Proto 3/4 downstream flow-control acknowledgement. |
| agent → relay | `{t:'push', id, notifications:[...]}` | Deliver APNs / FCM push notifications (Cloudflare edition; gated relays only). |
| relay → agent | `{t:'pushed', id, results}` / `{t:'pushed', id, unsupported:true}` | Push delivery results, or unsupported when push keys are not configured. |

## Binary Frame Format (Proto ≥ 2)

```text
[kind: u8][idLen: u8][id: idLen UTF-8 bytes][payload: remaining bytes]
```

| `kind` | Constant | Direction | Meaning |
| --- | --- | --- | --- |
| `1` | `HCHUNK` | agent → relay | HTTP response body bytes |
| `2` | `HBODY` | relay → agent | Streamed HTTP request body bytes (≤ 256 KiB slices) |
| `3` | `WBIN` | both | Binary WebSocket message |
| `4` | `WTEXT` | both | UTF-8 text WebSocket message |

## Resume Grace

When an agent includes `resume: [id, ...]` (or `resume: []` on initial connect), disconnecting parks active bridged client sockets for `RESUME_GRACE_S` (default `30` s) and buffers up to `1 MiB` per socket. Reconnecting with `resume: [keptIds...]` restores matching sockets, closes the rest with `1012`, answers `resumed: [...]`, and flushes buffered client messages in order.

## HTTP Endpoints

- `GET /` — Plain-text status banner.
- `GET /healthz` — JSON capabilities & health status (`ok`, `service`, `edition`, `version`, `protocol`, `authRequired`, `turnEnabled`, `pushEnabled`, plus `agents` on Rust or `locationHint`/`region` on Cloudflare).
- `GET /agent` — WebSocket upgrade for desktop agents (Cloudflare requires `?th=<tokenHash>`).
- `ANY /c/<token>/…` — Tunneled HTTP or WebSocket traffic to the live desktop matching `sha256_hex(token)`.
- `POST /turn` — Short-lived ICE/TURN credentials (`GET` returns `405`). Authenticates via `Authorization: Bearer <key|jwt>` (on gated relays) or `X-Shiro-Token: <liveTunnelCode>`. Returns `404` when TURN is unconfigured and `502` if upstream minting fails. Port 53 URLs from Cloudflare TURN are excluded.
