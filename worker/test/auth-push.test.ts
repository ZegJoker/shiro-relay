import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { authorize, authorizeTurn, sha256hex, verifyRelayToken } from '../src/shared.ts';
import { Buckets, clientBucket } from '../src/rate-limit.ts';
import { apnsRequestHeaders } from '../src/apns.ts';

const encode = (x: unknown) => Buffer.from(JSON.stringify(x)).toString('base64url');
const here = dirname(fileURLToPath(import.meta.url));
const mintScript = resolve(here, '../../scripts/mint-token.mjs');

for (const alg of ['EdDSA', 'ES256'] as const) {
    test(`${alg} JWKS requires a valid, unrevoked, expiring shiro-relay credential`, async () => {
        const algorithm =
            alg === 'EdDSA' ? 'Ed25519' : { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' as const };
        const keys = (await crypto.subtle.generateKey(algorithm, true, ['sign', 'verify'])) as CryptoKeyPair;
        const pubJwk = await crypto.subtle.exportKey('jwk', keys.publicKey);
        const env = {
            RELAY_JWKS: JSON.stringify({ keys: [{ kid: 'one', alg, ...pubJwk }] }),
        };
        const body =
            encode({ alg, kid: 'one' }) +
            '.' +
            encode({ aud: 'shiro-relay', sub: 'stan', jti: 'test-jti', exp: Math.floor(Date.now() / 1000) + 60 });
        const sig = await crypto.subtle.sign(algorithm, keys.privateKey, Buffer.from(body));
        const token = `${body}.${Buffer.from(sig).toString('base64url')}`;

        const ok = await authorize(env, token);
        assert.equal(ok.ok, true);
        if (ok.ok) assert.equal(ok.subject, 'stan');
        assert.equal((await authorize(env, `${token}!`)).ok, false);
        assert.equal((await authorize({ ...env, REVOKED_JTI: 'test-jti' }, token)).ok, false);
        assert.equal((await authorize({ ...env, REVOKED_SUB: 'stan' }, token)).ok, false);
    });
}

test('scripts/mint-token.mjs mints HS256 JWT with aud=shiro-relay verified by authorize()', async () => {
    const secret = 'test-mint-secret-xyz';
    const token = execFileSync(process.execPath, [mintScript, 'alice', '7'], {
        env: { ...process.env, RELAY_TOKEN_SECRET: secret },
        encoding: 'utf8',
    }).trim();
    const claims = await verifyRelayToken(token, secret);
    assert.ok(claims);
    assert.equal(claims.aud, 'shiro-relay');
    assert.equal(claims.sub, 'alice');
    assert.ok(typeof claims.jti === 'string' && claims.jti.length > 0);

    const auth = await authorize({ RELAY_TOKEN_SECRET: secret }, token);
    assert.equal(auth.ok, true);
    if (auth.ok) assert.equal(auth.subject, 'alice');

    const revokedRes = await authorize({ RELAY_TOKEN_SECRET: secret, REVOKED_JTI: claims.jti }, token);
    assert.equal(revokedRes.ok, false);
    if (!revokedRes.ok) assert.equal(revokedRes.code, 4401);
});

test('authorizeTurn accepts bearer on gated relay or live X-Shiro-Token tunnel proof', async () => {
    const liveCode = 'live-tunnel-secret-token-1234567890';
    const liveHash = await sha256hex(liveCode);
    const lookup = async (h: string) => (h === liveHash ? { account: 'desktop-owner' } : null);

    // Bearer registration key on gated relay
    const gatedOk = await authorizeTurn({ RELAY_REGISTRATION_KEY: 'reg-key' }, 'reg-key', null, lookup);
    assert.equal(gatedOk.ok, true);

    // Invalid bearer fails
    const gatedBad = await authorizeTurn({ RELAY_REGISTRATION_KEY: 'reg-key' }, 'wrong', null, lookup);
    assert.equal(gatedBad.ok, false);

    // Live X-Shiro-Token succeeds even on open relay
    const tunnelOk = await authorizeTurn({}, '', liveCode, lookup);
    assert.equal(tunnelOk.ok, true);
    if (tunnelOk.ok) assert.equal(tunnelOk.subject, 'desktop-owner');

    // Unknown token fails
    const tunnelBad = await authorizeTurn({}, '', 'unknown-code-1234567890', lookup);
    assert.equal(tunnelBad.ok, false);
});

test('rate-limit buckets, clientBucket isolation, and APNs topic allowlist', () => {
    const b = new Buckets();
    for (let i = 0; i < 10; i++) assert.ok(b.take('turn', 'x', 0));
    assert.ok(!b.take('turn', 'x', 0));
    assert.ok(b.take('turn', 'x', 360_000));

    const headers = apnsRequestHeaders('key', 'one,two', { topic: 'two', pushType: 'background' });
    assert.equal(headers['apns-topic'], 'two');
    assert.equal(headers['apns-priority'], '5');
    assert.equal(headers['apns-push-type'], 'background');
    assert.equal(apnsRequestHeaders('key', 'one,two', { topic: 'other' })['apns-topic'], 'one');
    assert.equal(
        apnsRequestHeaders('key', 'app.shirointelligence.shiro', { pushType: 'liveactivity' })['apns-topic'],
        'app.shirointelligence.shiro.push-type.liveactivity'
    );

    const absent = new Headers({ 'X-Forwarded-For': '1.2.3.4' });
    assert.equal(clientBucket(absent), null);
    assert.notEqual(clientBucket(absent, 'one'), clientBucket(absent, 'two'));
    assert.equal(clientBucket(new Headers({ 'CF-Connecting-IP': '192.0.2.1' }), 'one'), 'ip:192.0.2.1');
});
