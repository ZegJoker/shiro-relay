# Shiro Relay

Self-hostable, end-to-end encrypted reverse tunnel relay for [Shiro](https://shirointelligence.app).

Shiro Relay lets your mobile device reach your paired desktop from anywhere without opening firewall ports. It ships in two wire-compatible editions speaking **Shiro Protocol 1–4**:

- **Cloudflare Workers (TypeScript)** — 1-click serverless deploy using Free-plan SQLite Durable Objects + WebSocket Hibernation, optional APNs/FCM push delivery, and TURN minting.
- **Standalone Server (Rust + Docker)** — Single-binary Axum/Tokio server for any VPS or home server with Caddy automatic HTTPS and optional `coturn`.

> **Privacy & E2EE:** Shiro encrypts sessions end-to-end before they touch the relay. The relay only sees tunnel hashes (`sha256(token)`), connection timing, and ciphertext frame sizes. Never enable request-path access logging on reverse proxies in front of `/c/<token>/...`.

---

## Option 1: 1-Click Deploy on Cloudflare Workers (Free Plan)

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/ZegJoker/shiro-relay)

The root [`wrangler.jsonc`](wrangler.jsonc) uses SQLite-backed Durable Objects (`new_sqlite_classes: ["TunnelDO"]`) and WebSocket Hibernation, so personal deployments run comfortably on the **Cloudflare Workers Free plan**.

### Deploy via Wrangler CLI

```bash
git clone https://github.com/ZegJoker/shiro-relay.git
cd shiro-relay
npm install
npx wrangler deploy
```

### Lock down your relay (recommended)

By default, a freshly deployed relay is **open** (fine for quick testing: desktops are only reachable with their 256-bit connect code, but anyone who discovers your URL can register a tunnel). Add a shared registration key or signed JWT secret:

```bash
# Option A: Simple shared registration key
npx wrangler secret put RELAY_REGISTRATION_KEY

# Option B: Per-user HS256 JWTs (aud: "shiro-relay" or "alma-relay")
npx wrangler secret put RELAY_TOKEN_SECRET
RELAY_TOKEN_SECRET="your-secret" npm run mint-token -- alice 365

# Option C: Asymmetric JWKS (EdDSA / ES256)
npx wrangler secret put RELAY_JWKS
```

### Optional Cloudflare secrets (TURN & Push)

```bash
# Cloudflare Managed TURN (set TURN_PROVIDER = "cloudflare" in wrangler.jsonc)
npx wrangler secret put TURN_KEY_ID
npx wrangler secret put TURN_KEY_API_TOKEN

# Or self-hosted coturn static-auth-secret (set TURN_URLS in wrangler.jsonc)
npx wrangler secret put TURN_SECRET

# Optional APNs / FCM push notifications (requires a gated relay)
npx wrangler secret put APNS_KEY
npx wrangler secret put APNS_KEY_ID
npx wrangler secret put APNS_TEAM_ID
npx wrangler secret put FCM_SERVICE_ACCOUNT
```

Verify your deployment:

```bash
curl https://<your-worker>.workers.dev/healthz
```

---

## Option 2: Self-Host on a VPS with Rust & Docker

### Docker Compose (with automatic HTTPS via Caddy)

1. Point a DNS `A`/`AAAA` record (e.g. `relay.example.org`) at your server.
2. Configure `.env`:

```bash
git clone https://github.com/ZegJoker/shiro-relay.git
cd shiro-relay
cp .env.example .env
# Edit .env: set RELAY_DOMAIN and RELAY_REGISTRATION_KEY (or RELAY_TOKEN_SECRET)
```

3. Start the relay and Caddy:

```bash
docker compose up -d
```

4. Optional: include self-hosted `coturn` for WebRTC relay fallback (open UDP `3478` and `49160-49200`):

```bash
# Set TURN_SECRET and TURN_URLS in .env first
docker compose --profile turn up -d
```

### Run the Rust binary directly

```bash
cd server
cargo build --release
PORT=8787 RELAY_REGISTRATION_KEY="change-me" ./target/release/shiro-relay
```

Put a TLS-terminating reverse proxy (Caddy, nginx, or Cloudflare) in front of port `8787` with WebSocket upgrade support and buffering disabled (`flush_interval -1`).

---

## Connect from Shiro

1. Open **Shiro → More → Devices → Network & Relay**.
2. Enter your relay's HTTPS origin:
   - **Open relay:** `https://relay.example.org`
   - **Gated relay (registration key or JWT):** append `#<credential>` in the same field, e.g. `https://relay.example.org#your-registration-key`
3. Shiro strips the `#` fragment before making network requests and stores the credential securely in your device Keychain.
4. Tap **Test Connection** — Shiro calls `GET /healthz` and verifies protocol compatibility. Clear the field to disconnect and return to direct/CloudKit mode.

---

## Endpoints

| Endpoint | Description |
| --- | --- |
| `GET /` | Plain-text running banner |
| `GET /healthz` | Health & capabilities JSON (`service`, `edition`, `version`, `protocol`, `authRequired`, `turnEnabled`, `pushEnabled`, and `agents` on Rust) |
| `GET /agent?th=<sha256>` | WebSocket endpoint for desktop agents (protocol 1–4) |
| `ANY /c/<token>/…` | Tunneled HTTP & WebSocket (`/__shiro_e2e__`, `/__alma_e2e__`) traffic |
| `POST /turn` | Short-lived TURN credentials via `Authorization: Bearer <key\|jwt>` or live `X-Shiro-Token: <token>` |

See [docs/PROTOCOL.md](docs/PROTOCOL.md) for the complete wire protocol specification.

---

## Development & Tests

### Cloudflare Workers (TypeScript)

```bash
npm install
npm run typecheck
npm test
npx wrangler deploy --dry-run
```

### Standalone Rust Server

```bash
cargo test --manifest-path server/Cargo.toml
```

---

## License & Attribution

MIT License — see [LICENSE](LICENSE).

Derived from the MIT-licensed `alma-relay` (revision `5d21d184a92acaef148b80a32403487342d137ac`).
