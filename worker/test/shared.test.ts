import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { createServer } from 'node:http';
import {
    AUTO_LOCATION_HINTS,
    AckBatcher,
    BIN,
    BODY_WINDOW,
    MIN_BODY_WINDOW,
    PROTOCOL,
    VERSION,
    ackEagerForWindow,
    b64decode,
    b64encode,
    bodyWindow,
    buildHealthPayload,
    decodeBinary,
    decodeBinaryInto,
    encodeBinary,
    encodeBinaryParts,
    encodeBinaryPre,
    encodeId,
    formatAck,
    formatHcancel,
    formatHreqend,
    negotiateProtocol,
    parseClientPath,
    selectLocationHint,
    sha256hex,
    turnCredentials,
    validAutoHint,
    verifyRelayToken,
    type DecodedBinaryFrame,
} from '../src/shared.ts';
import { sendWithFetch, type ApnsTokenSource } from '../src/apns.ts';
import { sendFcm, type FcmTokenSource } from '../src/fcm.ts';

function signJwt(secret: string, payload: Record<string, unknown>): string {
    const b64u = (obj: unknown) => Buffer.from(JSON.stringify(obj)).toString('base64url');
    const body = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u(payload)}`;
    const sig = createHmac('sha256', secret).update(body).digest('base64url');
    return `${body}.${sig}`;
}

describe('protocol and healthz contract', () => {
    it('negotiates proto 1 through 4 and reports healthz metadata accurately', () => {
        assert.equal(PROTOCOL, 4);
        assert.equal(VERSION, '2.0.0');
        assert.deepEqual([undefined, 1, 2, 3, 4, 99].map(v => negotiateProtocol(v)), [1, 1, 2, 3, 4, 4]);
        assert.equal(negotiateProtocol(4, 2), 2);

        const open = buildHealthPayload({});
        assert.deepEqual(open, {
            ok: true,
            service: 'shiro-relay',
            edition: 'cloudflare',
            version: '2.0.0',
            protocol: 4,
            authRequired: false,
            turnEnabled: false,
            pushEnabled: false,
            locationHint: null,
        });

        const full = buildHealthPayload(
            {
                RELAY_REGISTRATION_KEY: 'secret',
                TURN_URLS: 'turn:turn.example.com:3478',
                TURN_SECRET: 'turn-secret',
                APNS_KEY: 'pem',
                APNS_KEY_ID: 'kid',
                APNS_TEAM_ID: 'tid',
                LOCATION_HINT: 'auto',
            },
            { continent: 'NA', longitude: -122.4 }
        );
        assert.equal(full.authRequired, true);
        assert.equal(full.turnEnabled, true);
        assert.equal(full.pushEnabled, true);
        assert.equal(full.locationHint, 'auto');
        assert.equal(full.region, 'wnam');
    });

    it('parses /c/<token>/... paths including /__shiro_e2e__ and /__alma_e2e__', () => {
        const tok = 'AbCdEfGhIjKlMnOpQrStUvWxYz012345';
        assert.deepEqual(parseClientPath(`/c/${tok}/__shiro_e2e__`), { code: tok, rest: '/__shiro_e2e__' });
        assert.deepEqual(parseClientPath(`/c/${tok}/__alma_e2e__`), { code: tok, rest: '/__alma_e2e__' });
        assert.deepEqual(parseClientPath(`/c/${tok}`), { code: tok, rest: '/' });
        assert.equal(parseClientPath('/c/short/test'), null);
        assert.equal(parseClientPath('/healthz'), null);
    });
});

describe('binary framing fast path', () => {
    it('round-trips ASCII and multi-byte UTF-8 stream ids with binary and string payloads', () => {
        const raw = new Uint8Array([0, 1, 2, 255, 128]);
        for (const id of ['h1', 'w42-987654', '流-🚀-9']) {
            const encBin = encodeBinary(BIN.WBIN, id, raw);
            const decBin = decodeBinary(encBin);
            assert.ok(decBin);
            assert.equal(decBin.kind, BIN.WBIN);
            assert.equal(decBin.id, id);
            assert.deepEqual(Array.from(decBin.data), Array.from(raw));

            const encTxt = encodeBinary(BIN.WTEXT, id, 'hello 世界');
            const decTxt = decodeBinary(encTxt);
            assert.ok(decTxt);
            assert.equal(decTxt.kind, BIN.WTEXT);
            assert.equal(decTxt.id, id);
            assert.equal(Buffer.from(decTxt.data).toString('utf8'), 'hello 世界');
        }
        assert.equal(decodeBinary(new Uint8Array([1])), null);
        assert.equal(decodeBinary(new Uint8Array([1, 5, 97, 98])), null);
    });

    it('encodeBinaryParts & decodeBinaryInto handle interleaved stream ids cleanly', () => {
        const parts = [new Uint8Array([1, 2]), new Uint8Array([3, 4, 5]), new Uint8Array([6])];
        const joined = new Uint8Array([1, 2, 3, 4, 5, 6]);
        const idBytes = encodeId('w99-123456');
        const enc = encodeBinaryParts(BIN.HBODY, idBytes, parts, joined.byteLength);
        assert.deepEqual(Array.from(enc), Array.from(encodeBinaryPre(BIN.HBODY, idBytes, joined)));

        const out: DecodedBinaryFrame = { kind: 0, id: '', data: null };
        assert.equal(decodeBinaryInto(new Uint8Array([1]), out), false);
        assert.equal(decodeBinaryInto(enc, out), true);
        assert.equal(out.kind, BIN.HBODY);
        assert.equal(out.id, 'w99-123456');
        assert.deepEqual(Array.from(out.data || []), Array.from(joined));
    });
});

describe('sha256hex, base64, and HS256 JWT rotation', () => {
    it('matches node:crypto sha256 exactly', async () => {
        for (const input of ['', 'abc', 'token-0123456789abcdef', '中文测试']) {
            const got = await sha256hex(input);
            const want = createHash('sha256').update(input).digest('hex');
            assert.equal(got, want);
        }
    });

    it('accepts both shiro-relay and alma-relay HS256 audiences and enforces exp/nbf/secret rotation', async () => {
        const now = Math.floor(Date.now() / 1000);
        const tokShiro = signJwt('secret-A', { sub: 'u1', aud: 'shiro-relay', exp: now + 600 });
        const tokAlma = signJwt('secret-A', { sub: 'u2', aud: 'alma-relay', exp: now + 600 });
        const tokOther = signJwt('secret-A', { sub: 'u3', aud: 'other-aud', exp: now + 600 });
        const tokExpired = signJwt('secret-A', { sub: 'u4', aud: 'shiro-relay', exp: now - 10 });
        const tokFutureNbf = signJwt('secret-A', { sub: 'u5', aud: 'shiro-relay', nbf: now + 120, exp: now + 600 });

        assert.equal((await verifyRelayToken(tokShiro, 'secret-A'))?.sub, 'u1');
        assert.equal((await verifyRelayToken(tokAlma, 'secret-A'))?.sub, 'u2');
        assert.equal(await verifyRelayToken(tokShiro, 'secret-B'), null);
        assert.equal(await verifyRelayToken(tokOther, 'secret-A'), null);
        assert.equal(await verifyRelayToken(tokExpired, 'secret-A'), null);
        assert.equal(await verifyRelayToken(tokFutureNbf, 'secret-A'), null);
    });

    it('b64encode and b64decode round-trip and never throw on malformed input', () => {
        for (const len of [0, 1, 2, 3, 17, 4099]) {
            const bytes = new Uint8Array(len);
            for (let i = 0; i < len; i++) bytes[i] = (i * 37 + 13) & 0xff;
            const b64 = b64encode(bytes);
            assert.equal(b64, Buffer.from(bytes).toString('base64'));
            assert.deepEqual(Array.from(b64decode(b64)), Array.from(bytes));
        }
        assert.doesNotThrow(() => b64decode('@@not!base64@@'));
    });
});

describe('location hints, AckBatcher, formatters, and TURN', () => {
    it('maps continents and NA longitude into canonical macro-regions', () => {
        assert.deepEqual(AUTO_LOCATION_HINTS, ['apac', 'enam', 'wnam', 'weur']);
        assert.equal(selectLocationHint({ continent: 'AS' }), 'apac');
        assert.equal(selectLocationHint({ continent: 'EU' }), 'weur');
        assert.equal(selectLocationHint({ continent: 'NA', longitude: '-122.4' }), 'wnam');
        assert.equal(selectLocationHint({ continent: 'NA', longitude: '-74.0' }), 'enam');
        assert.equal(validAutoHint(' WNAM '), 'wnam');
        assert.equal(validAutoHint('auto'), null);
    });

    it('AckBatcher coalesces and flushes cleanly', () => {
        const sent: Array<[string, number]> = [];
        const batcher = new AckBatcher((id, n) => sent.push([id, n]), { eager: 100, delayMs: 5000 });
        batcher.add('s1', 40);
        assert.notEqual(batcher.timer, null);
        batcher.add('s1', 60);
        assert.equal(batcher.timer, null);
        assert.deepEqual(sent, [['s1', 100]]);
        batcher.clear();
    });

    it('bodyWindow, ackEagerForWindow, and formatters handle edge cases', () => {
        assert.equal(bodyWindow(undefined), BODY_WINDOW);
        assert.equal(bodyWindow(1), MIN_BODY_WINDOW);
        assert.equal(ackEagerForWindow(16384 * 1024), 512 * 1024);
        assert.equal(formatAck('h1', 42), '{"t":"ack","id":"h1","n":42}');
        assert.equal(formatHcancel('h42-99'), '{"t":"hcancel","id":"h42-99"}');
        assert.equal(formatHreqend('h42-99'), '{"t":"hreqend","id":"h42-99"}');
    });

    it('mints coturn credentials and caches Cloudflare TURN credentials while filtering port 53', async () => {
        const coturn = await turnCredentials(
            { TURN_URLS: 'turn:t.test:3478?transport=udp', TURN_SECRET: 'secret-1' },
            'user-1'
        );
        assert.ok(coturn);
        assert.equal(coturn.iceServers.length, 1);
        assert.ok(coturn.iceServers[0].username?.includes(':'));
        assert.ok(coturn.iceServers[0].credential);

        let hits = 0;
        const srv = createServer((_req, res) => {
            hits++;
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(
                JSON.stringify({
                    iceServers: [
                        {
                            urls: [
                                'turn:turn.cloudflare.com:53?transport=udp',
                                `turn:t${hits}.example:3478?transport=udp`,
                            ],
                            username: `u${hits}`,
                            credential: `c${hits}`,
                        },
                    ],
                })
            );
        });
        await new Promise<void>(r => srv.listen(0, '127.0.0.1', () => r()));
        try {
            const addr = srv.address();
            assert.ok(addr && typeof addr === 'object');
            const base = {
                TURN_PROVIDER: 'cloudflare',
                TURN_API_URL: `http://127.0.0.1:${addr.port}`,
                TURN_KEY_ID: 'kid-1',
                TURN_KEY_API_TOKEN: 'tok-A',
                TURN_TTL: '3600',
            };
            const first = await turnCredentials({ ...base, TURN_CACHE_S: '60' }, 'user-1');
            const second = await turnCredentials({ ...base, TURN_CACHE_S: '60' }, 'user-1');
            assert.ok(first && second);
            assert.equal(hits, 1);
            assert.deepEqual(first.iceServers[0].urls, ['turn:t1.example:3478?transport=udp']);
            assert.equal(second.iceServers[0].username, first.iceServers[0].username);
        } finally {
            await new Promise<void>(r => srv.close(() => r()));
        }
    });

    it('sendWithFetch and sendFcm preserve batch ordering', async () => {
        const signer: ApnsTokenSource = {
            async token() {
                return 'jwt-ok';
            },
            async refresh() {
                return 'jwt-ok-2';
            },
        };
        const mkToken = (i: number) => i.toString(16).padStart(64, '0');
        const notes = Array.from({ length: 4 }, (_, i) => ({
            token: mkToken(i + 1),
            payload: { aps: { alert: `m${i}` } },
        }));
        const resApns = await sendWithFetch(signer, 'app.shirointelligence.shiro', notes, async () => {
            return new Response('', { status: 200 });
        });
        assert.deepEqual(
            resApns.map(r => r.token),
            notes.map(n => n.token)
        );
        assert.ok(resApns.every(r => r.status === 200));

        const fcmSender: FcmTokenSource = {
            endpoint: 'https://fcm.test/messages:send',
            async token() {
                return 'oauth-ok';
            },
        };
        const fcmNotes = Array.from({ length: 3 }, (_, i) => ({
            token: `${String(i).padStart(2, '0')}_${'a'.repeat(110)}`,
            payload: { data: { i: String(i) } },
        }));
        const resFcm = await sendFcm(fcmSender, fcmNotes, async () => {
            return new Response(JSON.stringify({ name: 'ok' }), { status: 200 });
        });
        assert.deepEqual(
            resFcm.map(r => r.token),
            fcmNotes.map(n => n.token)
        );
        assert.ok(resFcm.every(r => r.status === 200));
    });
});
