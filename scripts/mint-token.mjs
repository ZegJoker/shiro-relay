#!/usr/bin/env node
// Mint an HS256 JWT relay token for a relay configured with RELAY_TOKEN_SECRET.
//
//   RELAY_TOKEN_SECRET=… node scripts/mint-token.mjs <user-id> [days]
//
// Paste the token after a `#` fragment in Shiro → More → Devices → Network & Relay
// (e.g. https://relay.example.com#<token>). Rotate RELAY_TOKEN_SECRET to revoke all
// tokens at once, or add the token's `sub` / `jti` to REVOKED_SUB / REVOKED_JTI.

import { createHmac, randomUUID } from 'node:crypto';

const RELAY_AUDIENCE = 'shiro-relay';
const [sub, daysArg] = process.argv.slice(2);
const secret = process.env.RELAY_TOKEN_SECRET;

if (!sub || !secret) {
    console.error('usage: RELAY_TOKEN_SECRET=… node scripts/mint-token.mjs <user-id> [days]');
    process.exit(2);
}

const days = Number(daysArg || 365);
if (!Number.isFinite(days) || days <= 0) {
    console.error('days must be a positive number');
    process.exit(2);
}

const now = Math.floor(Date.now() / 1000);
const b64url = obj => Buffer.from(JSON.stringify(obj)).toString('base64url');
const header = b64url({ alg: 'HS256', typ: 'JWT' });
const payload = b64url({
    sub,
    aud: RELAY_AUDIENCE,
    jti: randomUUID(),
    iat: now,
    exp: now + Math.round(days * 86400),
});
const input = `${header}.${payload}`;
const sig = createHmac('sha256', secret).update(input).digest('base64url');
console.log(`${input}.${sig}`);
