// Shiro Relay — Cloudflare Workers + Durable Objects edition (TypeScript).
//
// One SQLite-backed Durable Object per desktop, named by its token hash:
//
//   desktop agent ──WSS /agent?th=<sha256>──▶ TunnelDO ◀── /c/<token>/* ── phone
//
// Uses WebSocket Hibernation so idle pairings incur near-zero cost on the
// Cloudflare Workers Free plan.

import { DurableObject } from 'cloudflare:workers';
import { Buckets, clientBucket, type BucketEntry, type RateLimitLane } from './rate-limit.ts';
import {
    ApnsSigner,
    SharedApnsToken,
    apnsSignerFromEnv,
    apnsTopic,
    sendWithFetch,
    type ApnsTokenRecord,
    type ApnsTokenSource,
} from './apns.ts';
import {
    FcmSender,
    SharedFcmSender,
    deliverPush,
    fcmSenderFromEnv,
    type FcmTokenRecord,
    type FcmTokenSource,
} from './fcm.ts';
import {
    AUTO_LOCATION_HINTS,
    AckBatcher,
    BIN,
    BODY_SLICE,
    PROTOCOL,
    VERSION,
    ackEagerForWindow,
    authorize,
    authorizeTurn,
    b64decode,
    b64encode,
    bearerOf,
    bodyWindow,
    buildHealthPayload,
    closeReason,
    decodeBinaryInto,
    encodeBinary,
    encodeBinaryParts,
    encodeBinaryPre,
    encodeId,
    formatAck,
    formatHcancel,
    formatHreqend,
    gated,
    isPushConfigured,
    isTokenHash,
    isTurnConfigured,
    negotiateProtocol,
    parseClientPath,
    sanitizeCloseCode,
    selectLocationHint,
    sha256hex,
    streamWindow,
    textDecoder,
    turnCredentials,
    validAutoHint,
    type CfGeoInfo,
    type DecodedBinaryFrame,
    type RelayEnv,
    type TunnelProof,
} from './shared.ts';

export interface WorkerEnv extends RelayEnv {
    TUNNEL: DurableObjectNamespace<TunnelDO>;
}

const HEAD_TIMEOUT_MS = 120_000;
const MB = 1024 * 1024;
const MAX_BODY = 23 * MB;
const FRAME1_MAX = 23 * MB;
const CLIENT_MAX_MESSAGE = 24 * MB;
const SMALL_BODY = 1 * MB;
const OPEN_QUEUE_MAX = 4 * MB;

const limit = (value: string | undefined, fallback: number): number => {
    const n = Number(value);
    return value !== undefined && value !== '' && Number.isFinite(n) && n >= 0 ? n : fallback;
};

const streamMaxBody = (env: RelayEnv): number => limit(env.MAX_BODY_MB, 100) * MB || Infinity;
const stallMs = (env: RelayEnv): number => limit(env.STALL_TIMEOUT_S, 60) * 1000;
const sizeOf = (n: number): string =>
    n < 1024 ? `${n} B` : n < MB ? `${(n / 1024).toFixed(1)} kB` : `${(n / MB).toFixed(1)} MB`;
const relayProtocol = (env: RelayEnv): number => negotiateProtocol(env.RELAY_PROTOCOL || PROTOCOL);
const COALESCE_MS = 10;
const resumeGraceMs = (env: RelayEnv): number => limit(env.RESUME_GRACE_S, 30) * 1000;
const PARK_QUEUE_MAX = 1 * MB;
const TIMEOUT = Symbol('timeout');
const READ_ERR = Symbol('read_err');

const JSON_HEADERS: Record<string, string> = Object.freeze({
    'content-type': 'application/json',
    'access-control-allow-origin': '*',
});
const TEXT_HEADERS: Record<string, string> = Object.freeze({
    'content-type': 'text/plain; charset=utf-8',
});
const ROOT_BODY = `Shiro relay ${VERSION} is running.\nUse this address in Shiro → More → Devices → Network & Relay.\n`;
const healthCache = new Map<string, string>();

const json = (status: number, obj: unknown): Response =>
    new Response(JSON.stringify(obj), { status, headers: JSON_HEADERS });

const OFFLINE_HEADER = 'x-shiro-tunnel-offline';
const OFFLINE_BODY = JSON.stringify({ error: 'Desktop is offline or the connect code is invalid' });
const OFFLINE_HEADERS: Record<string, string> = Object.freeze({
    'content-type': 'application/json',
    'access-control-allow-origin': '*',
    [OFFLINE_HEADER]: '1',
});
const offline = (): Response => new Response(OFFLINE_BODY, { status: 502, headers: OFFLINE_HEADERS });

const INTERNAL_ORIGIN = 'https://tunnel';

function pathAndQuery(rawUrl: string): string {
    if (rawUrl.startsWith('https://tunnel/')) return rawUrl.slice(INTERNAL_ORIGIN.length);
    const u = new URL(rawUrl);
    return u.pathname + u.search;
}

function splitUrl(rawUrl: string): { origin: string; pathname: string; search: string } {
    const schemeEnd = rawUrl.indexOf('://');
    if (schemeEnd === -1) {
        const u = new URL(rawUrl);
        return { origin: u.origin, pathname: u.pathname, search: u.search };
    }
    const pathStart = rawUrl.indexOf('/', schemeEnd + 3);
    if (pathStart === -1) {
        const q = rawUrl.indexOf('?', schemeEnd + 3);
        if (q === -1) return { origin: rawUrl, pathname: '/', search: '' };
        return { origin: rawUrl.slice(0, q), pathname: '/', search: rawUrl.slice(q) };
    }
    const origin = rawUrl.slice(0, pathStart);
    const q = rawUrl.indexOf('?', pathStart);
    if (q === -1) return { origin, pathname: rawUrl.slice(pathStart), search: '' };
    return { origin, pathname: rawUrl.slice(pathStart, q), search: rawUrl.slice(q) };
}

const decodedFrame: DecodedBinaryFrame = { kind: 0, id: '', data: null };

export default {
    async fetch(request: Request, env: WorkerEnv, ctx: ExecutionContext): Promise<Response> {
        const { origin, pathname, search } = splitUrl(request.url);
        const cf = (request as Request & { cf?: CfGeoInfo }).cf;

        if (pathname === '/healthz') {
            const payload = buildHealthPayload(env, cf);
            const key = `${payload.locationHint ?? ''}|${payload.region ?? ''}|${payload.protocol}|${payload.authRequired ? 1 : 0}|${payload.turnEnabled ? 1 : 0}|${payload.pushEnabled ? 1 : 0}`;
            let body = healthCache.get(key);
            if (!body) {
                body = JSON.stringify(payload);
                if (healthCache.size < 64) healthCache.set(key, body);
            }
            return new Response(body, { status: 200, headers: JSON_HEADERS });
        }

        if (pathname === '/') {
            return new Response(ROOT_BODY, { headers: TEXT_HEADERS });
        }

        if (pathname === '/turn') {
            if (request.method !== 'POST') return json(405, { error: 'Method not allowed' });
            const bearer = bearerOf(request.headers.get('authorization'));
            const auth = await authorizeTurn(env, bearer, request.headers.get('X-Shiro-Token'), hash =>
                liveTunnel(env, hash)
            );
            if (!auth.ok) return json(401, { error: auth.message });
            const ip = clientBucket(request.headers);
            if (
                (ip && !(await permit(env, 'turn', ip))) ||
                !(await permit(env, 'turn', `sub:${auth.subject || 'registration'}`))
            ) {
                return json(429, { error: 'TURN limit exceeded' });
            }
            let creds;
            try {
                creds = await turnCredentials(env, auth.subject || bearer);
            } catch {
                return json(502, { error: 'TURN credential generation failed' });
            }
            if (!creds) return json(404, { error: 'TURN not configured on this relay' });
            return json(200, creds);
        }

        if (pathname === '/agent') {
            if ((request.headers.get('upgrade') || '').toLowerCase() !== 'websocket') {
                return json(426, { error: 'WebSocket upgrade required' });
            }
            const url = new URL(request.url);
            const th = url.searchParams.get('th') || request.headers.get('x-shiro-token-hash') || '';
            if (!isTokenHash(th)) {
                return json(400, { error: 'Missing or invalid token hash (th)' });
            }
            const bucket = clientBucket(request.headers, th);
            if (bucket && !(await permit(env, 'agent', bucket))) {
                return json(429, { error: 'Slow down' });
            }
            const fwd = new Request('https://tunnel/agent', request);
            fwd.headers.set('x-shiro-tunnel-role', 'agent');
            const hint = agentHintFor(env, request, url);
            return tunnelWithHint(env, th, hint).fetch(fwd);
        }

        const parsed = parseClientPath(pathname);
        if (!parsed) return json(404, { error: 'Not found' });

        const th = await sha256hex(parsed.code);
        const target = `https://tunnel${parsed.rest}${search}`;

        if (isAutoLocation(env)) {
            return routeAutoClient(env, ctx, origin, request, th, target);
        }

        const hint = locationHint(env);
        const tunnel = tunnelWithHint(env, th, hint);
        const legacy = hint && legacyFallbackEnabled(env) ? tunnelWithHint(env, th, '') : null;
        if (!legacy) return tunnel.fetch(clientRequest(target, request));

        const length = Number(request.headers.get('content-length'));
        if (request.body && !(length > 0 && length <= SMALL_BODY)) {
            const probe = await tunnel.fetch(
                new Request('https://tunnel/', { headers: { 'x-shiro-tunnel-role': 'probe' } })
            );
            return (probe.headers.has(OFFLINE_HEADER) ? legacy : tunnel).fetch(clientRequest(target, request));
        }

        let init: Request | RequestInit = request;
        if (request.body) {
            const body = await request.arrayBuffer();
            if (body.byteLength > MAX_BODY) return json(413, { error: 'Request body too large' });
            init = { method: request.method, headers: request.headers, body, signal: request.signal };
        }
        const response = await tunnel.fetch(clientRequest(target, init));
        if (!response.headers.has(OFFLINE_HEADER)) return response;
        return legacy.fetch(clientRequest(target, init));
    },
};

function clientRequest(target: string, init: Request | RequestInit): Request {
    const fwd = new Request(target, init);
    fwd.headers.set('x-shiro-tunnel-role', 'client');
    return fwd;
}

const locationHint = (env: RelayEnv): string => String(env.LOCATION_HINT || '').trim().toLowerCase();
const isAutoLocation = (env: RelayEnv): boolean => locationHint(env) === 'auto';
const defaultLocationHint = (env: RelayEnv): string => validAutoHint(env.DEFAULT_LOCATION_HINT) || 'apac';
const legacyFallbackEnabled = (env: RelayEnv): boolean => String(env.LEGACY_FALLBACK ?? '1').trim() !== '0';

function agentHintFor(env: RelayEnv, request: Request, url: URL): string {
    const configured = locationHint(env);
    if (configured !== 'auto') return configured;
    const cf = (request as Request & { cf?: CfGeoInfo }).cf;
    return validAutoHint(url.searchParams.get('hint')) || selectLocationHint(cf, defaultLocationHint(env));
}

function tunnelWithHint(env: WorkerEnv, th: string, hint: string): DurableObjectStub<TunnelDO> {
    if (!hint) return env.TUNNEL.get(env.TUNNEL.idFromName(th));
    return env.TUNNEL.get(env.TUNNEL.idFromName(`${hint}:${th}`), {
        locationHint: hint as DurableObjectLocationHint,
    });
}

const ROUTE_CACHE_MAX = 4096;
const ROUTE_CACHE_TTL_S = 120;
const ROUTE_CACHE_TTL_MS = ROUTE_CACHE_TTL_S * 1000;
const routeCache = new Map<string, { hint: string; at: number }>();
const routeCacheKey = (origin: string, th: string): string => `${origin}/__shiro_route_cache/v1/${th}`;

function getEdgeCache(): Cache | undefined {
    return (globalThis as unknown as { caches?: { default?: Cache } }).caches?.default;
}

function routeCacheGet(th: string): string | null {
    const hit = routeCache.get(th);
    if (!hit) return null;
    if (Date.now() - hit.at > ROUTE_CACHE_TTL_MS) {
        routeCache.delete(th);
        return null;
    }
    return hit.hint;
}

function routeCacheSet(th: string, hint: string): void {
    if (routeCache.size >= ROUTE_CACHE_MAX && !routeCache.has(th)) {
        const oldest = routeCache.keys().next().value;
        if (oldest !== undefined) routeCache.delete(oldest);
    }
    routeCache.set(th, { hint, at: Date.now() });
}

async function routeCacheLookup(origin: string, th: string): Promise<string | null> {
    const l1 = routeCacheGet(th);
    if (l1 !== null) return l1;
    const edgeCache = getEdgeCache();
    if (!edgeCache) return null;
    try {
        const hit = await edgeCache.match(routeCacheKey(origin, th));
        if (!hit) return null;
        const raw = (await hit.text()).trim();
        if (raw === '' || validAutoHint(raw)) {
            routeCacheSet(th, raw);
            return raw;
        }
    } catch {
        /* ignore cache runtime failures */
    }
    return null;
}

function routeCacheStore(ctx: ExecutionContext | undefined, origin: string, th: string, hint: string): void {
    routeCacheSet(th, hint);
    const edgeCache = getEdgeCache();
    if (!edgeCache) return;
    try {
        const res = new Response(hint, { headers: { 'cache-control': `public, max-age=${ROUTE_CACHE_TTL_S}` } });
        const p = edgeCache.put(routeCacheKey(origin, th), res).catch(() => {});
        ctx?.waitUntil?.(p);
    } catch {
        /* ignore */
    }
}

function routeCacheEvict(ctx: ExecutionContext | undefined, origin: string, th: string): void {
    routeCache.delete(th);
    const edgeCache = getEdgeCache();
    if (!edgeCache) return;
    try {
        const p = edgeCache.delete(routeCacheKey(origin, th)).catch(() => {});
        ctx?.waitUntil?.(p);
    } catch {
        /* ignore */
    }
}

async function liveTunnel(env: WorkerEnv, hash: string): Promise<TunnelProof | null> {
    const hints: string[] = isAutoLocation(env) ? [...AUTO_LOCATION_HINTS] : [locationHint(env)];
    if (legacyFallbackEnabled(env) && !hints.includes('')) hints.push('');
    try {
        return await Promise.any(
            hints.map(async hint => {
                const response = await tunnelWithHint(env, hash, hint).fetch('https://tunnel/', {
                    headers: { 'x-shiro-tunnel-role': 'proof' },
                });
                if (response.status !== 200) throw new Error('offline');
                return (await response.json()) as TunnelProof;
            })
        );
    } catch {
        return null;
    }
}

async function probeHintOnline(env: WorkerEnv, th: string, hint: string): Promise<string> {
    const res = await tunnelWithHint(env, th, hint).fetch(
        new Request('https://tunnel/', { headers: { 'x-shiro-tunnel-role': 'probe' } })
    );
    res.body?.cancel?.().catch(() => {});
    if (res.headers.has(OFFLINE_HEADER)) {
        throw new Error('offline');
    }
    return hint;
}

async function firstOnlineHint(env: WorkerEnv, th: string, hints: string[]): Promise<string | null> {
    if (hints.length === 0) return null;
    try {
        return await Promise.any(hints.map(h => probeHintOnline(env, th, h)));
    } catch {
        return null;
    }
}

async function firstOnlineResponse(
    env: WorkerEnv,
    th: string,
    hints: string[],
    target: string,
    init: Request | RequestInit
): Promise<{ hint: string; res: Response } | null> {
    if (hints.length === 0) return null;
    let won = false;
    try {
        return await Promise.any(
            hints.map(async hint => {
                const res = await tunnelWithHint(env, th, hint).fetch(clientRequest(target, init));
                if (won || res.headers.has(OFFLINE_HEADER)) {
                    res.body?.cancel?.().catch(() => {});
                    throw new Error(won ? 'lost' : 'offline');
                }
                won = true;
                return { hint, res };
            })
        );
    } catch {
        return null;
    }
}

async function routeAutoClient(
    env: WorkerEnv,
    ctx: ExecutionContext,
    origin: string,
    request: Request,
    th: string,
    target: string
): Promise<Response> {
    const cached = await routeCacheLookup(origin, th);
    const cf = (request as Request & { cf?: CfGeoInfo }).cf;
    const local = selectLocationHint(cf, defaultLocationHint(env));
    const primary = cached !== null ? cached : local;
    const fallbacks: string[] = [];
    for (const h of AUTO_LOCATION_HINTS) {
        if (h !== primary) fallbacks.push(h);
    }
    if (legacyFallbackEnabled(env) && primary !== '') fallbacks.push('');

    const length = Number(request.headers.get('content-length'));
    if (request.body && !(length > 0 && length <= SMALL_BODY)) {
        const primaryProbe = await tunnelWithHint(env, th, primary).fetch(
            new Request('https://tunnel/', { headers: { 'x-shiro-tunnel-role': 'probe' } })
        );
        primaryProbe.body?.cancel?.().catch(() => {});
        if (!primaryProbe.headers.has(OFFLINE_HEADER)) {
            if (cached !== primary) routeCacheStore(ctx, origin, th, primary);
            return tunnelWithHint(env, th, primary).fetch(clientRequest(target, request));
        }
        routeCacheEvict(ctx, origin, th);
        const winner = await firstOnlineHint(env, th, fallbacks);
        if (winner === null) return offline();
        routeCacheStore(ctx, origin, th, winner);
        return tunnelWithHint(env, th, winner).fetch(clientRequest(target, request));
    }

    let init: Request | RequestInit = request;
    if (request.body) {
        const body = await request.arrayBuffer();
        if (body.byteLength > MAX_BODY) return json(413, { error: 'Request body too large' });
        init = { method: request.method, headers: request.headers, body, signal: request.signal };
    }
    const response = await tunnelWithHint(env, th, primary).fetch(clientRequest(target, init));
    if (!response.headers.has(OFFLINE_HEADER)) {
        if (cached !== primary) routeCacheStore(ctx, origin, th, primary);
        return response;
    }
    routeCacheEvict(ctx, origin, th);
    const isUpgrade = (request.headers.get('upgrade') || '').toLowerCase() === 'websocket';
    if (!isUpgrade && (request.method === 'GET' || request.method === 'HEAD')) {
        const hit = await firstOnlineResponse(env, th, fallbacks, target, init);
        if (!hit) return response;
        response.body?.cancel?.().catch(() => {});
        routeCacheStore(ctx, origin, th, hit.hint);
        return hit.res;
    }
    const winner = await firstOnlineHint(env, th, fallbacks);
    if (winner === null) return response;
    response.body?.cancel?.().catch(() => {});
    routeCacheStore(ctx, origin, th, winner);
    return tunnelWithHint(env, th, winner).fetch(clientRequest(target, init));
}

const APNS_TOKEN_OBJECT = 'apns:provider-token';
let apnsShared: { key: string; keyId: string | undefined; source: SharedApnsToken } | null = null;
let fcmShared: { raw: string; projectId: string; source: SharedFcmSender } | null = null;

function apnsTokenObject(env: WorkerEnv): DurableObjectStub<TunnelDO> {
    const raw = locationHint(env);
    const hint = raw === 'auto' ? defaultLocationHint(env) : raw;
    const id = env.TUNNEL.idFromName(APNS_TOKEN_OBJECT);
    return hint ? env.TUNNEL.get(id, { locationHint: hint as DurableObjectLocationHint }) : env.TUNNEL.get(id);
}

export function sharedFcmSender(
    env: WorkerEnv,
    tokenObject: (env: WorkerEnv) => DurableObjectStub<TunnelDO> = apnsTokenObject
): FcmTokenSource | null {
    if (!env.FCM_SERVICE_ACCOUNT) return null;
    const projectOverride = env.FCM_PROJECT_ID || '';
    if (fcmShared?.raw === env.FCM_SERVICE_ACCOUNT && fcmShared?.projectId === projectOverride) return fcmShared.source;
    const local = fcmSenderFromEnv(env);
    if (!local) return null;
    const source = new SharedFcmSender({
        projectId: local.projectId,
        fetchToken: async rejected => {
            try {
                const got = await tokenObject(env).fcmAccessToken(rejected);
                if (got) return got;
            } catch (err) {
                console.warn(
                    '[relay] shared FCM token unavailable, exchanging locally:',
                    err instanceof Error ? err.message : err
                );
            }
            if (rejected) await local.refresh(rejected);
            return local.current();
        },
    });
    fcmShared = { raw: env.FCM_SERVICE_ACCOUNT, projectId: projectOverride, source };
    return source;
}

export function apnsTokens(
    env: WorkerEnv,
    tokenObject: (env: WorkerEnv) => DurableObjectStub<TunnelDO> = apnsTokenObject
): ApnsTokenSource | null {
    if (!env.APNS_KEY) return null;
    if (apnsShared?.key === env.APNS_KEY && apnsShared.keyId === env.APNS_KEY_ID) return apnsShared.source;
    const local = apnsSignerFromEnv(env);
    if (!local) return null;
    const source = new SharedApnsToken(async rejected => {
        try {
            const got = await tokenObject(env).apnsProviderToken(rejected);
            if (got) return got;
        } catch (err) {
            console.warn(
                '[relay] shared APNs token unavailable, signing locally:',
                err instanceof Error ? err.message : err
            );
        }
        if (rejected) await local.refresh(rejected);
        return local.current();
    });
    apnsShared = { key: env.APNS_KEY, keyId: env.APNS_KEY_ID, source };
    return source;
}

interface AgentAttachment {
    role: 'agent';
    registered?: boolean;
    registering?: boolean;
    replaced?: boolean;
    deadline?: number;
    account?: string | null;
    proto?: number;
    resume?: boolean;
    registeredAt?: number;
}

interface ClientAttachment {
    role: 'client';
    id: string;
    agentClosed?: boolean;
}

type SocketAttachment = AgentAttachment | ClientAttachment | Record<string, unknown>;

interface AgentRecord {
    ws: WebSocket;
    proto: number;
    resume: boolean;
    account: string | null;
    registeredAt: number;
}

interface ClientRecord {
    ws: WebSocket;
    id: string;
    idBytes: Uint8Array;
    agentClosed: boolean;
}

interface HeadResult {
    status: number;
    headers?: Record<string, string | string[]>;
    error?: boolean;
    message?: string;
}

interface PendingRequest {
    enqueue: ((chunk: Uint8Array) => void) | null;
    close: (() => void) | null;
    fail: ((message: string) => void) | null;
    headResolve: ((res: HeadResult) => void) | null;
    headersSent: boolean;
    timer: ReturnType<typeof setTimeout> | null;
    credit: number;
    wake: (() => void) | null;
    enqueued: number;
    acked: number;
    declared: number;
}

interface StoredApnsToken extends ApnsTokenRecord {
    keyId: string;
}

interface StoredFcmToken extends FcmTokenRecord {
    clientEmail: string;
    projectId: string;
}

export class TunnelDO extends DurableObject<WorkerEnv> {
    pending: Map<string, PendingRequest> = new Map();
    preOpenQueues: Map<string, { frames: Array<string | ArrayBuffer>; bytes: number }> = new Map();
    parked: Map<string, { bytes: number; items: Array<string | ArrayBuffer> }> = new Map();
    queueKeepalive: ReturnType<typeof setInterval> | null = null;
    counter: number = 0;
    private _agent: AgentRecord | null | undefined = undefined;
    private _clients: Map<string, ClientRecord> | null = null;
    private _clientByWs: WeakMap<WebSocket, ClientRecord> = new WeakMap();
    private _lastClient: ClientRecord | null = null;
    private _alarmSet: boolean = false;
    streamWin: number;
    bodyWin: number;
    acks: AckBatcher;
    apns: ApnsTokenSource | null | undefined = undefined;
    apnsLocal: ApnsSigner | null | undefined = undefined;
    fcm: FcmTokenSource | null | undefined = undefined;
    fcmLocal: FcmSender | null | undefined = undefined;

    constructor(ctx: DurableObjectState, env: WorkerEnv) {
        super(ctx, env);
        this.streamWin = streamWindow(env.FLOW_STREAM_WINDOW_KB);
        this.bodyWin = bodyWindow(env.FLOW_BODY_WINDOW_KB);
        this.acks = new AckBatcher((id, n) => this.sendRawToAgent(formatAck(id, n)), {
            eager: ackEagerForWindow(this.streamWin),
        });
    }

    syncQueueKeepalive(): void {
        const active = this.preOpenQueues.size > 0 || this.parked.size > 0;
        if (active && !this.queueKeepalive) {
            this.queueKeepalive = setInterval(() => {
                if (this.preOpenQueues.size === 0 && this.parked.size === 0 && this.queueKeepalive) {
                    clearInterval(this.queueKeepalive);
                    this.queueKeepalive = null;
                }
            }, 60_000);
        } else if (!active && this.queueKeepalive) {
            clearInterval(this.queueKeepalive);
            this.queueKeepalive = null;
        }
    }

    fcmSender(): FcmTokenSource | null {
        if (this.fcm === undefined) {
            try {
                this.fcm = sharedFcmSender(this.env);
            } catch (err) {
                console.error('[relay] FCM service account misconfigured:', err instanceof Error ? err.message : err);
                this.fcm = null;
            }
        }
        return this.fcm;
    }

    apnsSigner(): ApnsTokenSource | null {
        if (this.apns === undefined) {
            try {
                this.apns = apnsTokens(this.env);
            } catch (err) {
                console.error('[relay] APNs key misconfigured:', err instanceof Error ? err.message : err);
                this.apns = null;
            }
        }
        return this.apns;
    }

    async apnsProviderToken(rejected: string | null = null): Promise<ApnsTokenRecord | null> {
        if (this.apnsLocal === undefined) this.apnsLocal = apnsSignerFromEnv(this.env);
        const signer = this.apnsLocal;
        if (!signer) return null;
        if (!signer.cached) {
            const saved = await this.ctx.storage.get<StoredApnsToken>('apnsToken');
            if (saved && saved.keyId === signer.keyId && typeof saved.token === 'string') {
                signer.cached = { token: saved.token, at: saved.at };
            }
        }
        const before = signer.cached?.token;
        if (rejected) await signer.refresh(rejected);
        else await signer.current();
        if (!signer.cached) return null;
        const { token, at } = signer.cached;
        if (token !== before) {
            await this.ctx.storage.put('apnsToken', { token, at, keyId: signer.keyId });
        }
        return { token, at };
    }

    async fcmAccessToken(rejected: string | null = null): Promise<FcmTokenRecord | null> {
        if (this.fcmLocal === undefined) this.fcmLocal = fcmSenderFromEnv(this.env);
        const sender = this.fcmLocal;
        if (!sender) return null;
        if (!sender.cached) {
            const saved = await this.ctx.storage.get<StoredFcmToken>('fcmToken');
            if (
                saved &&
                saved.clientEmail === sender.clientEmail &&
                saved.projectId === sender.projectId &&
                typeof saved.token === 'string' &&
                typeof saved.expiresAt === 'number'
            ) {
                sender.cached = { token: saved.token, expiresAt: saved.expiresAt };
            }
        }
        const before = sender.cached?.token;
        if (rejected) await sender.refresh(rejected);
        else await sender.current();
        if (!sender.cached) return null;
        const { token, expiresAt } = sender.cached;
        if (token !== before) {
            await this.ctx.storage.put('fcmToken', {
                token,
                expiresAt,
                clientEmail: sender.clientEmail,
                projectId: sender.projectId,
            });
        }
        return { token, expiresAt };
    }

    async handlePush(frame: Record<string, unknown>): Promise<void> {
        const id = String(frame.id || '');
        if (!gated(this.env) && (this.env.APNS_KEY || this.env.FCM_SERVICE_ACCOUNT)) {
            this.sendToAgent({ t: 'pushed', id, status: 401 });
            return;
        }
        if (!(await permit(this.env, 'push', this.agentInfo()?.account || 'registration'))) {
            this.sendToAgent({ t: 'pushed', id, status: 429 });
            return;
        }
        const signer = this.apnsSigner();
        const fcm = this.fcmSender();
        if (!signer && !fcm) {
            this.sendToAgent({ t: 'pushed', id, unsupported: true });
            return;
        }
        const results = await deliverPush(frame.notifications, {
            sendApns: signer ? list => sendWithFetch(signer, apnsTopic(this.env), list) : null,
            fcm,
        });
        const failed = results.filter(r => r.status !== 200).length;
        if (failed) {
            console.warn(
                `[relay] push: ${failed}/${results.length} rejected`,
                results.filter(r => r.status !== 200).map(r => r.reason || r.status)
            );
        }
        this.sendToAgent({ t: 'pushed', id, results });
    }

    nextId(prefix: string): string {
        return `${prefix}${++this.counter}-${Math.floor(Math.random() * 1e6)}`;
    }

    agentInfo(): AgentRecord | null {
        if (this._agent !== undefined) {
            if (this._agent && this._agent.ws.readyState === WebSocket.OPEN) return this._agent;
            this._agent = null;
            return null;
        }
        for (const ws of this.ctx.getWebSockets('agent')) {
            const att = ws.deserializeAttachment() as AgentAttachment | null;
            if (att?.registered && ws.readyState === WebSocket.OPEN) {
                this._agent = {
                    ws,
                    proto: att.proto || 1,
                    resume: Boolean(att.resume),
                    account: att.account || null,
                    registeredAt: Number(att.registeredAt) || 0,
                };
                return this._agent;
            }
        }
        this._agent = null;
        return null;
    }

    ensureClients(): Map<string, ClientRecord> {
        if (this._clients) return this._clients;
        const map = new Map<string, ClientRecord>();
        for (const ws of this.ctx.getWebSockets('client')) {
            const att = ws.deserializeAttachment() as ClientAttachment | null;
            if (att?.role === 'client' && att.id) {
                const cid = String(att.id);
                const rec: ClientRecord = { ws, id: cid, idBytes: encodeId(cid), agentClosed: Boolean(att.agentClosed) };
                map.set(cid, rec);
                this._clientByWs.set(ws, rec);
            }
        }
        this._clients = map;
        return map;
    }

    agentSocket(): WebSocket | null {
        return this.agentInfo()?.ws || null;
    }

    sendRawToAgent(raw: string, agent: AgentRecord | null = this.agentInfo()): boolean {
        if (!agent) return false;
        try {
            agent.ws.send(raw);
            return true;
        } catch {
            return false;
        }
    }

    sendToAgent(frame: Record<string, unknown>, agent: AgentRecord | null = this.agentInfo()): boolean {
        if (!agent) return false;
        try {
            agent.ws.send(JSON.stringify(frame));
            return true;
        } catch {
            return false;
        }
    }

    agentProto(): number {
        return this.agentInfo()?.proto || 1;
    }

    sendBinaryToAgent(
        kind: number,
        id: string,
        payload: Uint8Array | string,
        agent: AgentRecord | null = this.agentInfo()
    ): boolean {
        if (!agent) return false;
        try {
            agent.ws.send(encodeBinary(kind, id, payload));
            return true;
        } catch {
            return false;
        }
    }

    sendBinaryPreToAgent(
        kind: number,
        idBytes: Uint8Array,
        payload: Uint8Array | string,
        agent: AgentRecord | null = this.agentInfo()
    ): boolean {
        if (!agent) return false;
        try {
            agent.ws.send(encodeBinaryPre(kind, idBytes, payload));
            return true;
        } catch {
            return false;
        }
    }

    sendBinaryPartsToAgent(
        kind: number,
        idBytes: Uint8Array,
        parts: readonly Uint8Array[],
        totalBytes: number,
        agent: AgentRecord | null = this.agentInfo()
    ): boolean {
        if (!agent) return false;
        try {
            agent.ws.send(encodeBinaryParts(kind, idBytes, parts, totalBytes));
            return true;
        } catch {
            return false;
        }
    }

    sendWsToAgent(
        id: string,
        message: string | ArrayBuffer,
        agent: AgentRecord | null = this.agentInfo(),
        clientRec: ClientRecord | undefined = this.ensureClients().get(id)
    ): boolean | undefined {
        if (clientRec?.agentClosed) return undefined;
        if (!agent) return false;
        const isBinary = typeof message !== 'string';
        if (agent.proto >= 2) {
            const kind = isBinary ? BIN.WBIN : BIN.WTEXT;
            const payload: Uint8Array | string = isBinary ? new Uint8Array(message) : message;
            return clientRec?.idBytes
                ? this.sendBinaryPreToAgent(kind, clientRec.idBytes, payload, agent)
                : this.sendBinaryToAgent(kind, id, payload, agent);
        }
        return this.sendToAgent(
            isBinary ? { t: 'wmsg', id, b: b64encode(new Uint8Array(message)) } : { t: 'wmsg', id, s: message },
            agent
        );
    }

    async fetch(request: Request): Promise<Response> {
        const role = request.headers.get('x-shiro-tunnel-role');
        if (role === 'quota') {
            const lane = (request.headers.get('lane') || 'agent') as RateLimitLane;
            const limiter = new Buckets();
            const old = await this.ctx.storage.get<BucketEntry>('bucket');
            if (old) limiter.entries.set(`${lane}:single`, old);
            if (!limiter.take(lane, 'single')) return new Response(null, { status: 429 });
            const next = limiter.entries.get(`${lane}:single`);
            if (next) await this.ctx.storage.put('bucket', next);
            return new Response(null, { status: 204 });
        }
        if (role === 'agent') return this.acceptAgent();
        if (role === 'proof') {
            const agent = this.agentInfo();
            return agent ? json(200, { account: agent.account }) : offline();
        }
        if (role === 'probe') return this.agentInfo() ? new Response(null, { status: 204 }) : offline();
        if (role === 'evict') return this.handleEvict(Number(request.headers.get('x-shiro-evict-at') || 0));
        if (role === 'client') {
            if ((request.headers.get('upgrade') || '').toLowerCase() === 'websocket') {
                return this.acceptClientSocket(request);
            }
            return this.tunnelHttp(request);
        }
        return json(400, { error: 'Bad tunnel request' });
    }

    handleEvict(evictAt: number): Response {
        let evicted = false;
        for (const ws of this.ctx.getWebSockets('agent')) {
            const att = (ws.deserializeAttachment() as AgentAttachment | null) || { role: 'agent' as const };
            if (evictAt > 0 && Number(att.registeredAt) > evictAt) continue;
            if (att.registered) {
                evicted = true;
                try {
                    ws.serializeAttachment({ role: 'agent', registered: false, replaced: true });
                } catch {
                    /* ignore */
                }
                try {
                    ws.close(4000, 'Replaced by a newer connection');
                } catch {
                    /* ignore */
                }
                if (this._agent?.ws === ws) this._agent = null;
            }
        }
        if (evicted || (!this.agentInfo() && this.ensureClients().size > 0)) {
            this.dropTunnels('Desktop reconnected');
        }
        return new Response(null, { status: 204 });
    }

    evictOtherRegions(th: string, myHint: string, registeredAt: number): Promise<PromiseSettledResult<Response>[]> {
        const targets: string[] = AUTO_LOCATION_HINTS.filter(h => h !== myHint);
        if (legacyFallbackEnabled(this.env) && myHint !== '') targets.push('');
        const headers = { 'x-shiro-tunnel-role': 'evict', 'x-shiro-evict-at': String(registeredAt) };
        return Promise.allSettled(
            targets.map(h => tunnelWithHint(this.env, th, h).fetch(new Request('https://tunnel/', { headers })))
        );
    }

    async acceptAgent(): Promise<Response> {
        const pair = new WebSocketPair();
        const client = pair[0];
        const server = pair[1];
        this.ctx.acceptWebSocket(server, ['agent']);
        const deadline = Date.now() + 10_000;
        server.serializeAttachment({ role: 'agent', registered: false, deadline });
        await this.scheduleAlarm();
        return new Response(null, { status: 101, webSocket: client });
    }

    acceptClientSocket(request: Request): Response {
        const agent = this.agentSocket();
        if (!agent) return offline();

        const cap = limit(this.env.MAX_SOCKETS_PER_AGENT, 256);
        const clients = this.ensureClients();
        if (cap && clients.size >= cap) {
            return json(503, { error: 'Too many WebSockets on this relay' });
        }

        const path = pathAndQuery(request.url);
        const id = this.nextId('w');
        const pair = new WebSocketPair();
        const client = pair[0];
        const server = pair[1];
        this.ctx.acceptWebSocket(server, ['client', `c:${id}`]);
        server.serializeAttachment({ role: 'client', id });
        const rec: ClientRecord = { ws: server, id, idBytes: encodeId(id), agentClosed: false };
        clients.set(id, rec);
        this._clientByWs.set(server, rec);
        this._lastClient = rec;
        this.preOpenQueues.set(id, { frames: [], bytes: 0 });
        this.syncQueueKeepalive();
        this.sendToAgent({ t: 'wopen', id, path });
        return new Response(null, { status: 101, webSocket: client });
    }

    async tunnelHttp(request: Request): Promise<Response> {
        const agent = this.agentInfo();
        if (!agent) return offline();

        const path = pathAndQuery(request.url);
        const id = this.nextId('h');
        const streaming = agent.proto >= 2 && request.body !== null;
        const rawCL = Number(request.headers.get('content-length'));
        const expectedLen = Number.isFinite(rawCL) && rawCL > 0 ? rawCL : 0;

        let body: Uint8Array | null = null;
        if (!streaming && request.body) {
            try {
                const buf = await request.arrayBuffer();
                if (buf.byteLength > MAX_BODY) return json(413, { error: 'Request body too large' });
                body = buf.byteLength > 0 ? new Uint8Array(buf) : null;
            } catch {
                return json(400, { error: 'Failed to read request body' });
            }
        }

        const headers: Record<string, string> = {};
        for (const [key, value] of request.headers) {
            const k = key.toLowerCase();
            if (
                k === 'host' ||
                k === 'connection' ||
                k === 'content-length' ||
                k === 'accept-encoding' ||
                k.startsWith('x-shiro-tunnel') ||
                k.startsWith('cf-')
            ) {
                continue;
            }
            headers[k] = value;
        }

        const requestCap = limit(this.env.MAX_REQUESTS_PER_AGENT, 256);
        if (requestCap && this.pending.size >= requestCap) {
            return json(503, { error: 'Too many concurrent requests to this desktop' });
        }

        const entry: PendingRequest = {
            enqueue: null,
            close: null,
            fail: null,
            headResolve: null,
            headersSent: false,
            timer: null,
            credit: this.bodyWin,
            wake: null,
            enqueued: 0,
            acked: 0,
            declared: 0,
        };
        this.pending.set(id, entry);

        const head = new Promise<HeadResult>(resolve => {
            entry.headResolve = resolve;
        });

        const armHeadTimer = (): void => {
            entry.timer = setTimeout(() => {
                if (this.pending.get(id) === entry && !entry.headersSent) {
                    this.pending.delete(id);
                    this.sendRawToAgent(formatHcancel(id));
                    entry.headResolve?.({ status: 504, error: true, message: 'Desktop did not respond in time' });
                }
            }, HEAD_TIMEOUT_MS);
        };

        const clearEntryTimer = (): void => {
            if (entry.timer !== null) {
                clearTimeout(entry.timer);
                entry.timer = null;
            }
        };

        const cancelRequest = (): void => {
            if (this.pending.get(id) === entry) {
                this.pending.delete(id);
                clearEntryTimer();
                this.sendRawToAgent(formatHcancel(id));
                entry.close?.();
                entry.wake?.();
            }
        };

        const QUEUE_MARK = Math.min(1024 * 1024, Math.max(256 * 1024, Math.floor(this.streamWin / 16)));
        const acks = agent.proto >= 3;
        const stream = new ReadableStream<Uint8Array>(
            {
                start(controller) {
                    entry.enqueue = chunk => {
                        try {
                            controller.enqueue(chunk);
                            entry.enqueued += chunk.byteLength;
                        } catch {
                            /* client gone */
                        }
                    };
                    entry.close = () => {
                        try {
                            controller.close();
                        } catch {
                            /* already closed */
                        }
                    };
                    entry.fail = message => {
                        try {
                            controller.error(new Error(message));
                        } catch {
                            /* already closed */
                        }
                    };
                },
                pull: controller => {
                    if (!acks) return;
                    const delivered = entry.enqueued - Math.max(0, QUEUE_MARK - (controller.desiredSize ?? QUEUE_MARK));
                    if (delivered > entry.acked && this.pending.get(id) === entry) {
                        this.acks.add(id, delivered - entry.acked);
                        entry.acked = delivered;
                    }
                },
                cancel() {
                    cancelRequest();
                },
            },
            { highWaterMark: QUEUE_MARK, size: chunk => chunk.byteLength }
        );

        request.signal?.addEventListener?.('abort', cancelRequest);

        const sent = this.sendToAgent({
            t: 'hreq',
            id,
            method: request.method,
            path,
            headers,
            b: body ? b64encode(body) : undefined,
            ...(streaming ? { stream: true } : {}),
        });
        if (!sent) {
            this.pending.delete(id);
            return json(502, { error: 'Desktop disconnected from relay' });
        }
        if (streaming && request.body) {
            void this.pumpBody(id, entry, request.body, armHeadTimer, expectedLen);
        } else {
            armHeadTimer();
        }

        const res = await head;
        if (res.error) {
            this.pending.delete(id);
            return json(res.status, { error: res.message || 'Upstream error' });
        }
        entry.headersSent = true;

        const resHeaders = new Headers();
        for (const [key, value] of Object.entries(res.headers || {})) {
            const k = key.toLowerCase();
            if (k === 'connection' || k === 'keep-alive' || k === 'transfer-encoding' || k === 'content-length') continue;
            if (Array.isArray(value)) {
                for (const v of value) resHeaders.append(key, v);
            } else {
                resHeaders.append(key, value);
            }
        }

        if (res.status === 204 || res.status === 304) {
            this.pending.delete(id);
            clearEntryTimer();
            return new Response(null, { status: res.status, headers: resHeaders });
        }
        try {
            return new Response(stream, { status: res.status, headers: resHeaders });
        } catch {
            this.sendToAgent({ t: 'hcancel', id });
            this.pending.delete(id);
            clearEntryTimer();
            entry.close?.();
            entry.wake?.();
            return json(502, { error: 'Desktop sent a response status this platform cannot represent' });
        }
    }

    async pumpBody(
        id: string,
        entry: PendingRequest,
        body: ReadableStream<Uint8Array>,
        armHeadTimer: () => void,
        expectedLen: number = 0
    ): Promise<void> {
        const idBytes = encodeId(id);
        const live = (): boolean => this.pending.get(id) === entry;
        const maxBody = streamMaxBody(this.env);
        const reader = body.getReader();
        const giveUp = (): void => {
            void reader.cancel().catch(() => {});
        };
        const abort = (status: number, message: string): void => {
            giveUp();
            if (!live()) return;
            this.pending.delete(id);
            if (entry.timer !== null) {
                clearTimeout(entry.timer);
                entry.timer = null;
            }
            this.sendRawToAgent(formatHcancel(id));
            if (!entry.headersSent) entry.headResolve?.({ status, error: true, message });
            else entry.fail?.(message);
        };

        const parts: Uint8Array[] = [];
        let pendingBytes = 0;
        let deadline: ReturnType<typeof setTimeout> | null = null;
        let waitResolve: ((val: ReadableStreamReadResult<Uint8Array> | typeof TIMEOUT | typeof READ_ERR) => void) | null =
            null;
        let readState: number = 0;
        let readResult: ReadableStreamReadResult<Uint8Array> | null = null;
        let readErr: unknown = null;

        const clearDeadline = (): void => {
            if (deadline !== null) {
                clearTimeout(deadline);
                deadline = null;
            }
        };
        const startRead = (): void => {
            readState = 0;
            reader.read().then(
                res => {
                    readState = 1;
                    readResult = res;
                    const r = waitResolve;
                    if (r) {
                        waitResolve = null;
                        r(res);
                    }
                },
                err => {
                    readState = 2;
                    readErr = err;
                    const r = waitResolve;
                    if (r) {
                        waitResolve = null;
                        r(READ_ERR);
                    }
                }
            );
        };
        const nextRead = (): Promise<ReadableStreamReadResult<Uint8Array> | typeof TIMEOUT | typeof READ_ERR> => {
            if (readState === 1 && readResult) return Promise.resolve(readResult);
            if (readState === 2) return Promise.reject(readErr);
            if (pendingBytes > 0 && deadline === null) {
                deadline = setTimeout(() => {
                    deadline = null;
                    const r = waitResolve;
                    if (r) {
                        waitResolve = null;
                        r(TIMEOUT);
                    }
                }, COALESCE_MS);
            }
            return new Promise(resolve => {
                waitResolve = resolve;
            });
        };
        const flush = async (): Promise<boolean> => {
            clearDeadline();
            if (!pendingBytes) return true;
            while (entry.credit <= 0 && live()) {
                if (!(await this.creditFor(entry))) {
                    abort(504, 'Desktop stopped reading the request body');
                    return false;
                }
            }
            if (!live()) return false;
            const total = pendingBytes;
            const ok =
                parts.length === 1
                    ? this.sendBinaryPreToAgent(BIN.HBODY, idBytes, parts[0])
                    : this.sendBinaryPartsToAgent(BIN.HBODY, idBytes, parts, total);
            parts.length = 0;
            pendingBytes = 0;
            if (!ok) {
                abort(502, 'Desktop disconnected from relay');
                return false;
            }
            entry.credit -= total;
            return true;
        };

        let size = 0;
        startRead();
        try {
            for (;;) {
                const next = readState === 1 && readResult ? readResult : await nextRead();
                if (next === READ_ERR) throw readErr;
                if (next === TIMEOUT) {
                    if (!(await flush())) return giveUp();
                    continue;
                }
                if (next.done) break;
                const value = next.value;
                readResult = null;
                startRead();
                if (!live()) return giveUp();
                size += value.byteLength;
                if (size > maxBody) return abort(413, 'Request body too large');
                for (let offset = 0; offset < value.byteLength; ) {
                    const take = Math.min(value.byteLength - offset, BODY_SLICE - pendingBytes);
                    parts.push(
                        offset === 0 && take === value.byteLength ? value : value.subarray(offset, offset + take)
                    );
                    pendingBytes += take;
                    offset += take;
                    if (pendingBytes >= BODY_SLICE && !(await flush())) return giveUp();
                }
                if (expectedLen > 0 && size >= expectedLen && pendingBytes > 0 && !(await flush())) return giveUp();
            }
            if (!(await flush())) return;
        } catch {
            return abort(400, 'Failed to read request body');
        } finally {
            clearDeadline();
        }
        if (!live()) return;
        this.sendRawToAgent(formatHreqend(id));
        if (!entry.headersSent) armHeadTimer();
    }

    creditFor(entry: PendingRequest): Promise<boolean> {
        const stall = stallMs(this.env);
        return new Promise(resolve => {
            const timer = stall
                ? setTimeout(() => {
                      entry.wake = null;
                      resolve(false);
                  }, stall)
                : null;
            entry.wake = () => {
                if (timer !== null) clearTimeout(timer);
                entry.wake = null;
                resolve(true);
            };
        });
    }

    onBinaryFrame(message: ArrayBuffer | Uint8Array, proto: number = this.agentProto()): void {
        if (!decodeBinaryInto(message, decodedFrame)) return;
        const { kind, id, data } = decodedFrame;
        decodedFrame.data = null;
        if (!data) return;
        if (kind === BIN.HCHUNK) {
            this.pending.get(id)?.enqueue?.(data);
            return;
        }
        if (kind !== BIN.WBIN && kind !== BIN.WTEXT) return;
        const client = this.clientSocket(id);
        if (!client) return;
        try {
            client.send(kind === BIN.WTEXT ? textDecoder.decode(data) : data);
            if (proto >= 3) this.acks.add(id, data.byteLength);
        } catch {
            /* client gone */
        }
    }

    async handleRegister(
        ws: WebSocket,
        frame: Record<string, unknown>,
        isRegisteredAgent: boolean,
        attachment: AgentAttachment | null
    ): Promise<void> {
        if (isRegisteredAgent || attachment?.registered || attachment?.registering) return;
        ws.serializeAttachment({ ...(attachment || { role: 'agent' }), registering: true });

        const auth = await authorize(this.env, frame.key);
        if (ws.readyState !== WebSocket.OPEN) return;
        if (!auth.ok) {
            ws.send(JSON.stringify({ t: 'error', message: auth.message }));
            ws.close(auth.code || 4401, auth.reason || 'Unauthorized');
            return;
        }
        const account = auth.subject;
        if (account && !(await permit(this.env, 'agent', `sub:${account}`))) {
            ws.close(1013, 'Slow down');
            return;
        }

        const fullName = String(this.ctx.id.name || '');
        const colon = fullName.indexOf(':');
        const myHint = colon > 0 ? fullName.slice(0, colon) : '';
        const myHash = colon > 0 ? fullName.slice(colon + 1) : fullName;
        if (frame.tokenHash !== myHash) {
            ws.send(JSON.stringify({ t: 'error', message: 'Token hash mismatch' }));
            ws.close(4002, 'Token hash mismatch');
            return;
        }

        let replaced = false;
        const parked = !this.agentInfo() && this.ensureClients().size > 0;
        for (const other of this.ctx.getWebSockets('agent')) {
            if (other !== ws) {
                replaced = true;
                try {
                    other.serializeAttachment({ role: 'agent', registered: false, replaced: true });
                } catch {
                    /* ignore */
                }
                try {
                    other.close(4000, 'Replaced by a newer connection');
                } catch {
                    /* ignore */
                }
            }
        }

        const resume = Array.isArray(frame.resume) ? new Set(frame.resume.map(String)) : null;
        let resumed: Array<{ id: string; rec: ClientRecord; items: Array<string | ArrayBuffer> }> | null = null;
        if (resume) resumed = this.resumeTunnels(resume);
        else if (replaced || parked) this.dropTunnels('Desktop reconnected');

        const proto = negotiateProtocol(frame.proto, relayProtocol(this.env));
        const registeredAt = Date.now();
        ws.serializeAttachment({
            role: 'agent',
            registered: true,
            account,
            proto,
            resume: Boolean(resume),
            registeredAt,
        });
        this._agent = { ws, proto, resume: Boolean(resume), account, registeredAt };

        if (this._alarmSet || parked || (resumed && resumed.length > 0)) {
            this._alarmSet = false;
            this.ctx.waitUntil(this.ctx.storage.delete('resumeUntil').then(() => this.scheduleAlarm()));
        }

        ws.send(
            JSON.stringify({
                t: 'registered',
                proto,
                ...(proto >= 3 ? { window: this.streamWin } : {}),
                ...(myHint ? { region: myHint } : {}),
                ...(resumed ? { resumed: resumed.map(r => r.id) } : {}),
            })
        );
        for (const { id, rec, items } of resumed || []) {
            for (const item of items) this.sendWsToAgent(id, item, this._agent, rec);
        }
        if (isAutoLocation(this.env) && !replaced && !(resumed && resumed.length > 0)) {
            this.ctx.waitUntil(this.evictOtherRegions(myHash, myHint, registeredAt));
        }
        if (account) console.log(`[relay] agent registered for account ${account}${myHint ? ` (${myHint})` : ''}`);
    }

    webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): void | Promise<void> {
        const currentAgent = this.agentInfo();
        if (currentAgent?.ws === ws) {
            if (typeof message !== 'string' && currentAgent.proto >= 2) {
                this.onBinaryFrame(message, currentAgent.proto);
                return;
            }
        }
        let clientRec = this._clientByWs.get(ws);
        let attachment: SocketAttachment | null = null;
        if (!clientRec && currentAgent?.ws !== ws) {
            attachment = (ws.deserializeAttachment() as SocketAttachment | null) || {};
            if (attachment.role === 'client' && typeof attachment.id === 'string' && attachment.id) {
                const clients = this.ensureClients();
                clientRec = clients.get(attachment.id);
                if (!clientRec) {
                    const cid = attachment.id;
                    clientRec = { ws, id: cid, idBytes: encodeId(cid), agentClosed: Boolean(attachment.agentClosed) };
                    clients.set(cid, clientRec);
                }
                this._clientByWs.set(ws, clientRec);
            }
        }

        if (clientRec) {
            if (clientRec.agentClosed) return;
            const bytes = typeof message === 'string' ? message.length : message.byteLength;
            const proto = currentAgent?.proto || 1;
            const cap = proto >= 2 ? CLIENT_MAX_MESSAGE : FRAME1_MAX;
            if (bytes > cap) {
                ws.close(1009, proto >= 2 ? 'Message too large' : 'Message too large for protocol 1');
                return;
            }
            const queue = this.preOpenQueues.get(clientRec.id);
            if (queue) {
                queue.frames.push(message);
                queue.bytes += bytes;
                if (queue.bytes > OPEN_QUEUE_MAX) {
                    this.preOpenQueues.delete(clientRec.id);
                    this.syncQueueKeepalive();
                    try {
                        ws.close(1009, 'Too much data before the desktop answered');
                    } catch {
                        /* client gone */
                    }
                }
            } else if (!currentAgent) {
                this.park(ws, clientRec.id, message);
            } else {
                this.sendWsToAgent(clientRec.id, message, currentAgent, clientRec);
            }
            return;
        }

        const isRegisteredAgent = currentAgent?.ws === ws;
        if (!isRegisteredAgent) {
            if (!attachment) attachment = (ws.deserializeAttachment() as SocketAttachment | null) || {};
            if (attachment.role !== 'agent') return;
        }

        let frame: Record<string, unknown>;
        try {
            frame = JSON.parse(typeof message === 'string' ? message : textDecoder.decode(message)) as Record<
                string,
                unknown
            >;
        } catch {
            return;
        }

        if (frame.t === 'register') {
            return this.handleRegister(ws, frame, isRegisteredAgent, attachment as AgentAttachment | null);
        }

        if (!isRegisteredAgent && !(attachment as AgentAttachment | null)?.registered) return;

        switch (frame.t) {
            case 'push':
                return this.handlePush(frame);
            case 'hres': {
                const fid = String(frame.id || '');
                const entry = this.pending.get(fid);
                if (!entry) {
                    this.sendRawToAgent(formatHcancel(fid));
                    return;
                }
                if (entry.timer !== null) {
                    clearTimeout(entry.timer);
                    entry.timer = null;
                }
                const frameHeaders = (frame.headers || {}) as Record<string, string | string[]>;
                const declared = Number(frameHeaders['content-length'] || 0);
                entry.declared = Number.isFinite(declared) && declared > 0 ? declared : 0;
                entry.headResolve?.({ status: Number(frame.status) || 200, headers: frameHeaders });
                break;
            }
            case 'hchunk': {
                const entry = this.pending.get(String(frame.id || ''));
                if (!entry || typeof frame.b !== 'string') return;
                entry.enqueue?.(b64decode(frame.b));
                break;
            }
            case 'hack': {
                const entry = this.pending.get(String(frame.id || ''));
                const n = Number(frame.n);
                if (!entry || !(n > 0)) return;
                entry.credit = Math.min(this.bodyWin, entry.credit + n);
                if (entry.credit > 0) entry.wake?.();
                break;
            }
            case 'hend': {
                const fid = String(frame.id || '');
                const entry = this.pending.get(fid);
                if (!entry) return;
                this.pending.delete(fid);
                if (entry.timer !== null) {
                    clearTimeout(entry.timer);
                    entry.timer = null;
                }
                if (!entry.headersSent) entry.headResolve?.({ status: 200, headers: {} });
                if (entry.declared > 0 && entry.enqueued < entry.declared) {
                    console.log(
                        `[relay] response ${fid} ended after ${sizeOf(entry.enqueued)} of the ${sizeOf(entry.declared)} it declared; the phone's stream is short`
                    );
                }
                entry.close?.();
                entry.wake?.();
                break;
            }
            case 'herr': {
                const fid = String(frame.id || '');
                const entry = this.pending.get(fid);
                if (!entry) return;
                this.pending.delete(fid);
                if (entry.timer !== null) {
                    clearTimeout(entry.timer);
                    entry.timer = null;
                }
                entry.wake?.();
                const msg = String(frame.message || 'Upstream error');
                if (!entry.headersSent) {
                    entry.headResolve?.({ status: 502, error: true, message: msg });
                } else {
                    console.log(
                        `[relay] desktop failed response ${fid} after ${sizeOf(entry.enqueued)} of body (${msg.slice(0, 120)}); the phone's response is cut`
                    );
                    entry.fail?.(msg);
                }
                break;
            }
            case 'wopened': {
                const wid = String(frame.id || '');
                const queue = this.preOpenQueues.get(wid);
                if (this.preOpenQueues.delete(wid)) this.syncQueueKeepalive();
                if (queue?.frames.length) {
                    const rec = this.ensureClients().get(wid);
                    for (const queued of queue.frames) this.sendWsToAgent(wid, queued, currentAgent, rec);
                }
                break;
            }
            case 'werr': {
                const wid = String(frame.id || '');
                if (this.preOpenQueues.delete(wid)) this.syncQueueKeepalive();
                this.markAgentClosed(wid);
                this.closeClientSocket(wid, 1011, 'Desktop could not open the socket');
                break;
            }
            case 'wmsg': {
                const client = this.clientSocket(String(frame.id || ''));
                if (!client) return;
                try {
                    if (typeof frame.s === 'string') client.send(frame.s);
                    else if (typeof frame.b === 'string') client.send(b64decode(frame.b));
                } catch {
                    /* client gone */
                }
                break;
            }
            case 'wclose': {
                const wid = String(frame.id || '');
                if (this.preOpenQueues.delete(wid)) this.syncQueueKeepalive();
                this.markAgentClosed(wid);
                this.closeClientSocket(wid, sanitizeCloseCode(frame.code), String(frame.reason || ''));
                break;
            }
        }
    }

    clientSocket(id: string): WebSocket | null {
        const last = this._lastClient;
        if (last && last.id === id) return last.ws;
        const rec = this.ensureClients().get(id);
        if (rec) this._lastClient = rec;
        return rec?.ws || null;
    }

    closeClientSocket(id: string, code: number, reason: string): void {
        const client = this.ensureClients().get(id)?.ws;
        if (!client || client.readyState !== WebSocket.OPEN) return;
        if (this._lastClient?.id === id) this._lastClient = null;
        try {
            client.close(code, closeReason(reason));
        } catch (error) {
            console.warn('WebSocket close failed', code, error instanceof Error ? error.message : String(error));
            client.close(4000, closeReason(reason));
        }
    }

    markAgentClosed(id: string): void {
        const rec = this.ensureClients().get(id);
        if (!rec) return;
        rec.agentClosed = true;
        try {
            rec.ws.serializeAttachment({ role: 'client', id, agentClosed: true });
        } catch {
            /* gone */
        }
    }

    async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
        try {
            ws.close(sanitizeCloseCode(code), closeReason(reason));
        } catch {
            /* already closed */
        }
        if (this._agent?.ws === ws) this._agent = null;
        const cachedClient = this._clientByWs.get(ws);
        if (cachedClient) {
            this._clientByWs.delete(ws);
            if (this._lastClient?.ws === ws) this._lastClient = null;
            if (this._clients?.get(cachedClient.id)?.ws === ws) this._clients.delete(cachedClient.id);
        }
        const attachment = (ws.deserializeAttachment() as SocketAttachment | null) || {};
        if (attachment.role === 'agent' && attachment.registered) {
            if (attachment.resume && this.ensureClients().size > 0) {
                this.failRequests();
                this._alarmSet = true;
                await this.ctx.storage.put('resumeUntil', Date.now() + resumeGraceMs(this.env));
                await this.scheduleAlarm();
            } else {
                this.dropTunnels('Desktop disconnected');
            }
        } else if (attachment.role === 'client') {
            const cid = String(attachment.id);
            this.preOpenQueues.delete(cid);
            this.parked.delete(cid);
            if (this._lastClient?.id === cid && this._lastClient.ws === ws) this._lastClient = null;
            if (this._clients?.get(cid)?.ws === ws) this._clients.delete(cid);
            this.syncQueueKeepalive();
            if (!attachment.agentClosed && !cachedClient?.agentClosed) {
                this.sendToAgent({ t: 'wclose', id: cid, code: sanitizeCloseCode(code), reason: closeReason(reason) });
            }
        }
    }

    dropTunnels(reason: string): void {
        this._lastClient = null;
        this.parked.clear();
        this.failRequests();
        for (const rec of this.ensureClients().values()) {
            this.markAgentClosed(rec.id);
            this.closeClientSocket(rec.id, 1012, reason);
        }
    }

    failRequests(): void {
        this.acks.clear();
        for (const [id, entry] of this.pending) {
            if (entry.timer !== null) {
                clearTimeout(entry.timer);
                entry.timer = null;
            }
            entry.wake?.();
            if (!entry.headersSent) {
                entry.headResolve?.({ status: 502, error: true, message: 'Desktop disconnected from relay' });
            } else {
                entry.fail?.('Desktop disconnected from relay');
            }
            this.pending.delete(id);
        }
        this.preOpenQueues.clear();
        this.syncQueueKeepalive();
    }

    park(ws: WebSocket, id: string, message: string | ArrayBuffer): void {
        let held = this.parked.get(id);
        if (!held) {
            held = { bytes: 0, items: [] };
            this.parked.set(id, held);
        }
        held.bytes += typeof message === 'string' ? message.length * 3 : message.byteLength;
        if (held.bytes > PARK_QUEUE_MAX) {
            this.parked.delete(id);
            this.syncQueueKeepalive();
            try {
                ws.close(1012, 'Desktop disconnected');
            } catch {
                /* ignore */
            }
            return;
        }
        held.items.push(message);
        this.syncQueueKeepalive();
    }

    resumeTunnels(ids: Set<string>): Array<{ id: string; rec: ClientRecord; items: Array<string | ArrayBuffer> }> {
        this.failRequests();
        const kept: Array<{ id: string; rec: ClientRecord; items: Array<string | ArrayBuffer> }> = [];
        for (const rec of this.ensureClients().values()) {
            if (ids.has(rec.id)) {
                kept.push({ id: rec.id, rec, items: this.parked.get(rec.id)?.items || [] });
                continue;
            }
            if (this._lastClient === rec) this._lastClient = null;
            this.markAgentClosed(rec.id);
            try {
                rec.ws.close(1012, 'Desktop reconnected');
            } catch {
                /* ignore */
            }
        }
        this.parked.clear();
        this.syncQueueKeepalive();
        return kept;
    }

    async scheduleAlarm(): Promise<void> {
        const deadlines: Array<number | undefined> = [await this.ctx.storage.get<number>('resumeUntil')];
        for (const socket of this.ctx.getWebSockets('agent')) {
            const info = socket.deserializeAttachment() as AgentAttachment | null;
            if (!info?.registered && socket.readyState === WebSocket.OPEN) deadlines.push(info?.deadline);
        }
        const finite = deadlines.filter((d): d is number => typeof d === 'number' && Number.isFinite(d));
        if (finite.length > 0) await this.ctx.storage.setAlarm(Math.min(...finite));
        else await this.ctx.storage.deleteAlarm();
    }

    async alarm(): Promise<void> {
        const now = Date.now();
        for (const socket of this.ctx.getWebSockets('agent')) {
            const info = socket.deserializeAttachment() as AgentAttachment | null;
            if (!info?.registered && typeof info?.deadline === 'number' && info.deadline <= now) {
                socket.close(4401, 'Registration timeout');
            }
        }
        const resumeUntil = await this.ctx.storage.get<number>('resumeUntil');
        if (typeof resumeUntil === 'number' && resumeUntil <= now) {
            this._alarmSet = false;
            await this.ctx.storage.delete('resumeUntil');
            if (!this.agentSocket()) this.dropTunnels('Desktop disconnected');
        }
        await this.scheduleAlarm();
    }

    async webSocketError(ws: WebSocket): Promise<void> {
        return this.webSocketClose(ws, 1011, 'WebSocket error');
    }
}

async function permit(env: WorkerEnv, lane: RateLimitLane, identity: string): Promise<boolean> {
    const key = await sha256hex(identity);
    const stub = env.TUNNEL.get(env.TUNNEL.idFromName(`quota:${lane}:${key}`));
    return (await stub.fetch('https://quota/', { headers: { 'x-shiro-tunnel-role': 'quota', lane } })).ok;
}
