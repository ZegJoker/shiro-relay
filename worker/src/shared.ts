// Shared protocol, framing, auth, and TURN helpers for Shiro Relay (Workers edition).
// Uses standard WebCrypto + Web APIs so it runs identically in Cloudflare Workers and Node >= 22.

import { revoked, verifyAsymmetric, type AuthEnv, type JwtClaims } from './auth.ts';

export const VERSION = '2.0.0';
export const PROTOCOL = 4;

export interface RelayEnv extends AuthEnv {
    RELAY_REGISTRATION_KEY?: string;
    RELAY_TOKEN_SECRET?: string;
    RELAY_TOKEN_MESSAGE?: string;
    RELAY_PROTOCOL?: string;
    LOCATION_HINT?: string;
    DEFAULT_LOCATION_HINT?: string;
    LEGACY_FALLBACK?: string;
    FLOW_STREAM_WINDOW_KB?: string;
    FLOW_BODY_WINDOW_KB?: string;
    MAX_BODY_MB?: string;
    MAX_REQUESTS_PER_AGENT?: string;
    MAX_SOCKETS_PER_AGENT?: string;
    STALL_TIMEOUT_S?: string;
    RESUME_GRACE_S?: string;
    TURN_PROVIDER?: string;
    TURN_URLS?: string;
    TURN_SECRET?: string;
    TURN_TTL?: string;
    TURN_KEY_ID?: string;
    TURN_KEY_API_TOKEN?: string;
    TURN_API_URL?: string;
    TURN_CACHE_S?: string;
    APNS_KEY?: string;
    APNS_KEY_ID?: string;
    APNS_TEAM_ID?: string;
    APNS_TOPICS?: string;
    APNS_TOPIC?: string;
    FCM_SERVICE_ACCOUNT?: string;
    FCM_PROJECT_ID?: string;
}

export interface TunnelProof {
    account?: string | null;
}

export type AuthResult =
    | { ok: true; subject: string | null }
    | { ok: false; message: string; reason?: string; code?: number };

export function gated(env: RelayEnv): boolean {
    return Boolean(env.RELAY_JWKS || env.RELAY_REGISTRATION_KEY || env.RELAY_TOKEN_SECRET);
}

export function isTurnConfigured(env: RelayEnv): boolean {
    if (String(env.TURN_PROVIDER || 'coturn').toLowerCase() === 'cloudflare') {
        return Boolean(env.TURN_KEY_ID && env.TURN_KEY_API_TOKEN);
    }
    const urls = String(env.TURN_URLS || '')
        .split(',')
        .map(s => s.trim())
        .filter(Boolean);
    return urls.length > 0 && Boolean(env.TURN_SECRET);
}

export function isPushConfigured(env: RelayEnv): boolean {
    const apnsReady = Boolean(env.APNS_KEY && env.APNS_KEY_ID && env.APNS_TEAM_ID);
    return apnsReady || Boolean(env.FCM_SERVICE_ACCOUNT);
}

// A tunnel proof is the original code, never the public registration hash.
// Use the registered account when available so bearer and tunnel share its quota.
export async function authorizeTurn(
    env: RelayEnv,
    bearer: string,
    token: string | null,
    lookup: (hash: string) => Promise<TunnelProof | null>
): Promise<AuthResult> {
    if (bearer && gated(env)) return authorize(env, bearer);
    if (typeof token === 'string' && token.length > 0 && token.length <= 512) {
        const hash = await sha256hex(token);
        const agent = await lookup(hash);
        if (agent) return { ok: true, subject: agent.account || `tunnel:${hash}` };
    }
    return { ok: false, message: 'TURN authentication required' };
}

/** Negotiated version: the lower of what the desktop offers and the relay allows. */
export function negotiateProtocol(offered: unknown, relayMax: number = PROTOCOL): number {
    const n = Math.floor(Number(offered));
    const max = Math.max(1, Math.min(PROTOCOL, Math.floor(Number(relayMax)) || PROTOCOL));
    return Number.isFinite(n) && n >= 2 ? Math.min(n, max) : 1;
}

/** Binary frame kinds (protocol 2+). */
export const BIN = Object.freeze({
    HCHUNK: 1, // agent -> relay: response body bytes
    HBODY: 2, // relay -> agent: request body bytes
    WBIN: 3, // both: a binary WebSocket message
    WTEXT: 4, // both: a text WebSocket message, UTF-8
} as const);

export type BinKind = (typeof BIN)[keyof typeof BIN];

/** Request body bytes the relay may send ahead of the desktop's `hack`s. */
export const BODY_WINDOW = 4 * 1024 * 1024;
/** Smallest request body window a relay may configure. */
export const MIN_BODY_WINDOW = 256 * 1024;
/** Largest request body slice the relay puts in one frame. */
export const BODY_SLICE = 256 * 1024;

/** Configured request-body credit window in bytes (`kb` from `FLOW_BODY_WINDOW_KB`, or 4 MiB default). */
export function bodyWindow(kb: unknown): number {
    const n = Math.floor(Number(kb) * 1024);
    return Number.isFinite(n) && n > 0 ? Math.max(MIN_BODY_WINDOW, n) : BODY_WINDOW;
}

/** Protocol 3+: bytes of one stream the desktop may send ahead of the relay's `ack`s. */
export const STREAM_WINDOW = 1024 * 1024;
/** Smallest window a relay may advertise. */
export const MIN_STREAM_WINDOW = 64 * 1024;
const ACK_EAGER = 64 * 1024;
const ACK_DELAY_MS = 5;

/** The window a relay advertises: `kb` from its configuration, or the default. */
export function streamWindow(kb: unknown): number {
    const n = Math.floor(Number(kb) * 1024);
    return Number.isFinite(n) && n > 0 ? Math.max(MIN_STREAM_WINDOW, n) : STREAM_WINDOW;
}

/**
 * Scales the eager ack threshold with the advertised window (1/8 window,
 * clamped to [64 KiB, 512 KiB]).
 */
export function ackEagerForWindow(windowBytes: unknown): number {
    const w = Number(windowBytes);
    if (!Number.isFinite(w) || w <= STREAM_WINDOW) return ACK_EAGER;
    return Math.max(ACK_EAGER, Math.min(512 * 1024, Math.floor(w / 8)));
}

const SIMPLE_ID = /^[A-Za-z0-9_-]{1,64}$/;

export function formatAck(id: string, n: number): string {
    const s = String(id);
    return SIMPLE_ID.test(s) ? `{"t":"ack","id":"${s}","n":${n}}` : JSON.stringify({ t: 'ack', id: s, n });
}

export function formatHcancel(id: string): string {
    const s = String(id);
    return SIMPLE_ID.test(s) ? `{"t":"hcancel","id":"${s}"}` : JSON.stringify({ t: 'hcancel', id: s });
}

export function formatHreqend(id: string): string {
    const s = String(id);
    return SIMPLE_ID.test(s) ? `{"t":"hreqend","id":"${s}"}` : JSON.stringify({ t: 'hreqend', id: s });
}

/**
 * Protocol 3+ acknowledgements, coalesced per stream: `send(id, n)` goes out
 * once a stream has `eager` bytes owed, or `delayMs` after the first.
 */
export class AckBatcher {
    send: (id: string, n: number) => void;
    eager: number;
    delayMs: number;
    owed: Map<string, number> = new Map();
    private _alt: Map<string, number> = new Map();
    timer: ReturnType<typeof setTimeout> | null = null;

    constructor(send: (id: string, n: number) => void, options: { eager?: number; delayMs?: number } = {}) {
        const { eager = ACK_EAGER, delayMs = ACK_DELAY_MS } = options;
        this.send = send;
        this.eager = eager > 0 ? eager : ACK_EAGER;
        this.delayMs = delayMs >= 0 ? delayMs : ACK_DELAY_MS;
    }

    add(id: string, n: number): void {
        if (!(n > 0)) return;
        const total = (this.owed.get(id) || 0) + n;
        if (total >= this.eager) {
            this.owed.delete(id);
            if (this.owed.size === 0 && this.timer !== null) {
                clearTimeout(this.timer);
                this.timer = null;
            }
            this.send(id, total);
            return;
        }
        this.owed.set(id, total);
        this.timer ??= setTimeout(() => this.flush(), this.delayMs);
    }

    flush(): void {
        if (this.timer !== null) {
            clearTimeout(this.timer);
            this.timer = null;
        }
        const size = this.owed.size;
        if (size === 0) return;
        if (size === 1) {
            const first = this.owed.entries().next().value;
            this.owed.clear();
            if (first) this.send(first[0], first[1]);
            return;
        }
        const batch = this.owed;
        this.owed = this._alt;
        this._alt = batch;
        try {
            for (const [id, n] of batch) this.send(id, n);
        } finally {
            batch.clear();
        }
    }

    clear(): void {
        if (this.timer !== null) {
            clearTimeout(this.timer);
            this.timer = null;
        }
        this.owed.clear();
    }
}

export const textEncoder = new TextEncoder();
export const textDecoder = new TextDecoder();

type BufferCtor = typeof Buffer;
const NodeBuffer: BufferCtor | undefined =
    typeof globalThis.Buffer === 'function' && typeof globalThis.Buffer.allocUnsafe === 'function'
        ? globalThis.Buffer
        : undefined;

const HAS_UINT8_TO_B64 = typeof (Uint8Array.prototype as unknown as { toBase64?: () => string }).toBase64 === 'function';
const HAS_UINT8_FROM_B64 =
    typeof (Uint8Array as unknown as { fromBase64?: (s: string) => Uint8Array }).fromBase64 === 'function';

function allocFrame(len: number): Uint8Array {
    return NodeBuffer ? NodeBuffer.allocUnsafe(len) : new Uint8Array(len);
}

const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));

/** Pre-encode a stream id once per bridged socket or streamed upload. */
export function encodeId(id: string): Uint8Array {
    const idStr = String(id);
    const idBytes = textEncoder.encode(idStr);
    if (idBytes.length > 255) throw new Error('frame id too long');
    return idBytes;
}

/** Zero-scan binary frame encoder using pre-encoded `idBytes` from `encodeId`. */
export function encodeBinaryPre(kind: number, idBytes: Uint8Array, payload: Uint8Array | string): Uint8Array {
    const idLen = idBytes.byteLength;
    const bytes = typeof payload === 'string' ? textEncoder.encode(payload) : payload;
    const out = allocFrame(2 + idLen + bytes.byteLength);
    out[0] = kind;
    out[1] = idLen;
    out.set(idBytes, 2);
    out.set(bytes, 2 + idLen);
    return out;
}

/** Single-allocation binary frame encoder for coalesced chunk arrays. */
export function encodeBinaryParts(
    kind: number,
    idBytes: Uint8Array,
    parts: readonly Uint8Array[],
    totalBytes: number
): Uint8Array {
    const idLen = idBytes.byteLength;
    const out = allocFrame(2 + idLen + totalBytes);
    out[0] = kind;
    out[1] = idLen;
    out.set(idBytes, 2);
    let at = 2 + idLen;
    for (let i = 0; i < parts.length; i++) {
        const part = parts[i];
        out.set(part, at);
        at += part.byteLength;
    }
    return out;
}

/** `[kind:u8][idLength:u8][id:utf8][payload]` */
export function encodeBinary(kind: number, id: string, payload: Uint8Array | string): Uint8Array {
    const idStr = String(id);
    const bytes = typeof payload === 'string' ? textEncoder.encode(payload) : payload;
    let ascii = idStr.length <= 255;
    if (ascii) {
        for (let i = 0; i < idStr.length; i++) {
            if (idStr.charCodeAt(i) >= 0x80) {
                ascii = false;
                break;
            }
        }
    }
    if (ascii) {
        const idLen = idStr.length;
        const out = allocFrame(2 + idLen + bytes.byteLength);
        out[0] = kind;
        out[1] = idLen;
        for (let i = 0; i < idLen; i++) out[2 + i] = idStr.charCodeAt(i);
        out.set(bytes, 2 + idLen);
        return out;
    }
    return encodeBinaryPre(kind, encodeId(idStr), bytes);
}

const ID_CACHE_SLOTS = 4;
const idCacheBufs = Array.from({ length: ID_CACHE_SLOTS }, () => new Uint8Array(256));
const idCacheLens = new Int16Array(ID_CACHE_SLOTS).fill(-1);
const idCacheStrs: string[] = new Array<string>(ID_CACHE_SLOTS).fill('');

function decodeStreamId(view: Uint8Array, idLen: number): string {
    for (let s = 0; s < ID_CACHE_SLOTS; s++) {
        if (idCacheLens[s] !== idLen) continue;
        const buf = idCacheBufs[s];
        let same = true;
        for (let i = 0; i < idLen; i++) {
            if (view[2 + i] !== buf[i]) {
                same = false;
                break;
            }
        }
        if (same) {
            const hit = idCacheStrs[s];
            if (s > 0) {
                idCacheBufs[s] = idCacheBufs[0];
                idCacheBufs[0] = buf;
                idCacheLens[s] = idCacheLens[0];
                idCacheLens[0] = idLen;
                idCacheStrs[s] = idCacheStrs[0];
                idCacheStrs[0] = hit;
            }
            return hit;
        }
    }
    const dataOff = 2 + idLen;
    let id = '';
    let ascii = true;
    for (let i = 2; i < dataOff; i++) {
        const c = view[i];
        if (c >= 0x80) {
            ascii = false;
            break;
        }
        id += String.fromCharCode(c);
    }
    if (!ascii) id = textDecoder.decode(view.subarray(2, dataOff));
    const slotBuf = idCacheBufs[ID_CACHE_SLOTS - 1];
    for (let s = ID_CACHE_SLOTS - 1; s > 0; s--) {
        idCacheBufs[s] = idCacheBufs[s - 1];
        idCacheLens[s] = idCacheLens[s - 1];
        idCacheStrs[s] = idCacheStrs[s - 1];
    }
    for (let i = 0; i < idLen; i++) slotBuf[i] = view[2 + i];
    idCacheBufs[0] = slotBuf;
    idCacheLens[0] = idLen;
    idCacheStrs[0] = id;
    return id;
}

export interface DecodedBinaryFrame {
    kind: number;
    id: string;
    data: Uint8Array | null;
}

export function decodeBinaryInto(bytes: Uint8Array | ArrayBuffer, out: DecodedBinaryFrame): boolean {
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (view.length < 2) return false;
    const idLen = view[1];
    const dataOff = 2 + idLen;
    if (view.length < dataOff) return false;
    out.kind = view[0];
    out.id = decodeStreamId(view, idLen);
    out.data = view.subarray(dataOff);
    return true;
}

export function decodeBinary(bytes: Uint8Array | ArrayBuffer): { kind: number; id: string; data: Uint8Array } | null {
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (view.length < 2) return null;
    const idLen = view[1];
    const dataOff = 2 + idLen;
    if (view.length < dataOff) return null;
    return { kind: view[0], id: decodeStreamId(view, idLen), data: view.subarray(dataOff) };
}

export const AUTO_LOCATION_HINTS = Object.freeze(['apac', 'enam', 'wnam', 'weur'] as const);
export type AutoLocationHint = (typeof AUTO_LOCATION_HINTS)[number];
const AUTO_HINT_SET: ReadonlySet<string> = new Set(AUTO_LOCATION_HINTS);

export function validAutoHint(value: unknown): AutoLocationHint | null {
    const h = String(value || '').trim().toLowerCase();
    return AUTO_HINT_SET.has(h) ? (h as AutoLocationHint) : null;
}

export interface CfGeoInfo {
    continent?: string;
    longitude?: string | number;
}

export function selectLocationHint(cf: CfGeoInfo | undefined | null, fallback: string = 'apac'): AutoLocationHint {
    const fb = validAutoHint(fallback) || 'apac';
    const continent = String(cf?.continent || '').trim().toUpperCase();
    switch (continent) {
        case 'AS':
        case 'OC':
            return 'apac';
        case 'EU':
        case 'AF':
            return 'weur';
        case 'SA':
        case 'AN':
            return 'enam';
        case 'NA': {
            const lon = Number(cf?.longitude);
            return Number.isFinite(lon) && lon < -100 ? 'wnam' : 'enam';
        }
        default:
            return fb;
    }
}

const CLIENT_PATH = /^\/c\/([A-Za-z0-9_-]{16,128})(\/.*)?$/;

export function parseClientPath(pathWithQuery: string | null | undefined): { code: string; rest: string } | null {
    const m = CLIENT_PATH.exec(pathWithQuery || '');
    if (!m) return null;
    return { code: m[1], rest: m[2] || '/' };
}

export function isTokenHash(s: unknown): s is string {
    return typeof s === 'string' && /^[a-f0-9]{64}$/.test(s);
}

export async function sha256hex(text: string): Promise<string> {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', textEncoder.encode(text)));
    let hex = '';
    for (let i = 0; i < digest.length; i++) hex += HEX[digest[i]];
    return hex;
}

const NON_B64 = /[^A-Za-z0-9+/=]/;
const NON_B64_GLOBAL = /[^A-Za-z0-9+/=]/g;

export function b64encode(bytes: Uint8Array | ArrayBuffer): string {
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (NodeBuffer) {
        return NodeBuffer.from(view.buffer, view.byteOffset, view.byteLength).toString('base64');
    }
    if (HAS_UINT8_TO_B64) {
        return (view as unknown as { toBase64(): string }).toBase64();
    }
    let binary = '';
    const chunk = 0x8000;
    for (let i = 0; i < view.length; i += chunk) {
        binary += String.fromCharCode(...view.subarray(i, i + chunk));
    }
    return btoa(binary);
}

export function b64decode(text: unknown): Uint8Array {
    const raw = String(text);
    if (NodeBuffer) {
        return NodeBuffer.from(raw, 'base64');
    }
    if (HAS_UINT8_FROM_B64) {
        try {
            return (Uint8Array as unknown as { fromBase64(s: string): Uint8Array }).fromBase64(
                NON_B64.test(raw) ? raw.replace(NON_B64_GLOBAL, '') : raw
            );
        } catch {
            // Fall through to permissive atob behavior for truncated/unpadded malformed frames.
        }
    }
    let binary: string;
    try {
        binary = atob(NON_B64.test(raw) ? raw.replace(NON_B64_GLOBAL, '') : raw);
    } catch {
        binary = '';
    }
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
}

function b64urlDecode(s: string): Uint8Array {
    const p = s.replace(/-/g, '+').replace(/_/g, '/');
    return b64decode(p + '='.repeat((4 - (p.length % 4)) % 4));
}

export function safeEqual(a: unknown, b: unknown): boolean {
    const x = textEncoder.encode(String(a));
    const y = textEncoder.encode(String(b));
    if (x.length !== y.length) return false;
    let diff = 0;
    for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
    return diff === 0;
}

export function sanitizeCloseCode(code: unknown): number {
    const n = Number(code);
    if (n === 1000 || (n >= 3000 && n <= 4999)) return n;
    return 1000;
}

export function closeReason(reason: unknown, max: number = 120): string {
    const text = String(reason ?? '');
    const bytes = textEncoder.encode(text);
    if (bytes.length <= max) return text;
    let end = max;
    while (end > 0 && (bytes[end] & 0xc0) === 0x80) end--;
    return textDecoder.decode(bytes.subarray(0, end));
}

// ---------------------------------------------------------------------------
// Signed relay tokens (HS256 via RELAY_TOKEN_SECRET; accepts aud "shiro-relay" or "alma-relay").
// ---------------------------------------------------------------------------
export const RELAY_AUDIENCE = 'shiro-relay';
export const ACCEPTED_RELAY_AUDIENCES: ReadonlySet<string> = new Set(['shiro-relay', 'alma-relay']);

let cachedVerifyKey: { secret: string; key: CryptoKey } | null = null;
async function relayVerifyKey(secret: string): Promise<CryptoKey> {
    const s = String(secret);
    if (cachedVerifyKey?.secret === s) return cachedVerifyKey.key;
    const key = await crypto.subtle.importKey('raw', textEncoder.encode(s), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    cachedVerifyKey = { secret: s, key };
    return key;
}

export async function verifyRelayToken(token: unknown, secret: string): Promise<JwtClaims | null> {
    try {
        const parts = String(token || '').split('.');
        if (parts.length !== 3) return null;
        const key = await relayVerifyKey(secret);
        const sig = b64urlDecode(parts[2]);
        const data = textEncoder.encode(`${parts[0]}.${parts[1]}`);
        const ok = await crypto.subtle.verify('HMAC', key, sig as BufferSource, data as BufferSource);
        if (!ok) return null;
        const header = JSON.parse(textDecoder.decode(b64urlDecode(parts[0]))) as { alg?: string };
        if (header.alg !== 'HS256') return null;
        const claims = JSON.parse(textDecoder.decode(b64urlDecode(parts[1]))) as JwtClaims;
        if (typeof claims.aud !== 'string' || !ACCEPTED_RELAY_AUDIENCES.has(claims.aud)) return null;
        const now = Math.floor(Date.now() / 1000);
        if (typeof claims.exp === 'number' && claims.exp <= now) return null;
        if (claims.nbf != null && (typeof claims.nbf !== 'number' || !Number.isFinite(claims.nbf) || claims.nbf > now)) return null;
        if (typeof claims.sub !== 'string' || !claims.sub) return null;
        return claims;
    } catch {
        return null;
    }
}

export async function authorize(env: RelayEnv, presented: unknown): Promise<AuthResult> {
    if (env.RELAY_JWKS) {
        const claims = await verifyAsymmetric(env, presented);
        return claims
            ? { ok: true, subject: String(claims.sub) }
            : { ok: false, code: 4401, reason: 'Unauthorized', message: 'A valid relay token is required' };
    }
    if (env.RELAY_TOKEN_SECRET) {
        const claims = await verifyRelayToken(presented, env.RELAY_TOKEN_SECRET);
        if (!claims || revoked(env, claims)) {
            return {
                ok: false,
                message: env.RELAY_TOKEN_MESSAGE || 'A valid relay token is required',
                reason: 'Relay token required',
                code: 4401,
            };
        }
        return { ok: true, subject: String(claims.sub) };
    }
    if (env.RELAY_REGISTRATION_KEY && !safeEqual(presented || '', env.RELAY_REGISTRATION_KEY)) {
        return { ok: false, message: 'Invalid registration key', reason: 'Invalid registration key', code: 4003 };
    }
    return { ok: true, subject: null };
}

// ---------------------------------------------------------------------------
// TURN credentials (coturn static-auth-secret + Cloudflare Managed TURN).
// ---------------------------------------------------------------------------
export interface IceServer {
    urls: string[];
    username?: string;
    credential?: string;
    [key: string]: unknown;
}

export interface TurnCredentialsResult {
    iceServers: IceServer[];
    ttl: number;
    expiresAt: number;
}

let cachedTurnKey: { secret: string; key: CryptoKey } | null = null;
async function turnSignKey(secret: string): Promise<CryptoKey> {
    const s = String(secret);
    if (cachedTurnKey?.secret === s) return cachedTurnKey.key;
    const key = await crypto.subtle.importKey('raw', textEncoder.encode(s), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
    cachedTurnKey = { secret: s, key };
    return key;
}

export async function turnCredentials(env: RelayEnv, subject: string | null | undefined): Promise<TurnCredentialsResult | null> {
    if (String(env.TURN_PROVIDER || 'coturn').toLowerCase() === 'cloudflare') {
        return cloudflareTurnCredentials(env, subject);
    }
    const urls = String(env.TURN_URLS || '')
        .split(',')
        .map(s => s.trim())
        .filter(Boolean);
    if (urls.length === 0 || !env.TURN_SECRET) return null;
    const ttl = Math.min(86400, Math.max(300, Number(env.TURN_TTL) || 43200));
    const expiresAt = Math.floor(Date.now() / 1000) + ttl;
    const id = (await sha256hex(String(subject || 'anon'))).slice(0, 12);
    const username = `${expiresAt}:${id}`;
    const key = await turnSignKey(env.TURN_SECRET);
    const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, textEncoder.encode(username)));
    return { iceServers: [{ urls, username, credential: b64encode(mac) }], ttl, expiresAt };
}

const TURN_CACHE_MAX = 2048;
const cfTurnCache = new Map<string, { token: string; result: TurnCredentialsResult; cacheUntil: number }>();

function turnCacheSeconds(env: RelayEnv, ttl: number): number {
    if (env.TURN_CACHE_S !== undefined && env.TURN_CACHE_S !== '') {
        const n = Number(env.TURN_CACHE_S);
        return Number.isFinite(n) && n >= 0 ? Math.min(n, Math.floor(ttl / 2)) : 0;
    }
    if (env.TURN_API_URL) return 0;
    return Math.min(600, Math.floor(ttl / 2));
}

async function cloudflareTurnCredentials(
    env: RelayEnv,
    subject: string | null | undefined
): Promise<TurnCredentialsResult | null> {
    const keyId = String(env.TURN_KEY_ID || '');
    const token = String(env.TURN_KEY_API_TOKEN || '');
    if (!keyId || !token) return null;
    const ttl = Math.min(86400, Math.max(300, Number(env.TURN_TTL) || 43200));
    const id = (await sha256hex(String(subject || 'anon'))).slice(0, 12);
    const base = String(env.TURN_API_URL || 'https://rtc.live.cloudflare.com').replace(/\/+$/, '');
    const cacheSec = turnCacheSeconds(env, ttl);
    const nowSec = Math.floor(Date.now() / 1000);
    const cacheKey = cacheSec > 0 ? `${keyId}\0${base}\0${ttl}\0${id}` : '';
    if (cacheKey) {
        const hit = cfTurnCache.get(cacheKey);
        if (hit && hit.token === token && nowSec < hit.cacheUntil) {
            return { ...hit.result, ttl: Math.max(60, hit.result.expiresAt - nowSec) };
        }
        if (hit) cfTurnCache.delete(cacheKey);
    }
    let res: Response;
    try {
        res = await fetch(`${base}/v1/turn/keys/${encodeURIComponent(keyId)}/credentials/generate-ice-servers`, {
            method: 'POST',
            headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
            body: JSON.stringify({ ttl, customIdentifier: id }),
        });
    } catch (err) {
        throw new Error(`cloudflare turn api unreachable: ${err instanceof Error ? err.message : String(err)}`);
    }
    if (!res.ok) throw new Error(`cloudflare turn api answered ${res.status}`);
    const body = (await res.json().catch(() => null)) as { iceServers?: Array<Record<string, unknown>> } | null;
    const servers = Array.isArray(body?.iceServers) ? body.iceServers : null;
    if (!servers || servers.length === 0) throw new Error('cloudflare turn api answered no iceServers');
    const port53 = (url: unknown) => /:53(\?|$)/.test(String(url));
    const kept: IceServer[] = servers
        .map(s => {
            const rawUrls = Array.isArray(s.urls) ? s.urls : [s.urls];
            const filtered = rawUrls.map(String).filter(u => !port53(u));
            return { ...s, urls: filtered } as IceServer;
        })
        .filter(s => s.urls.length > 0);
    const result: TurnCredentialsResult = { iceServers: kept, ttl, expiresAt: Math.floor(Date.now() / 1000) + ttl };
    if (cacheKey) {
        if (cfTurnCache.size >= TURN_CACHE_MAX && !cfTurnCache.has(cacheKey)) {
            const oldest = cfTurnCache.keys().next().value;
            if (oldest !== undefined) cfTurnCache.delete(oldest);
        }
        cfTurnCache.set(cacheKey, { token, result, cacheUntil: nowSec + cacheSec });
    }
    return result;
}

/** Bearer value of an Authorization header. */
export function bearerOf(header: string | null | undefined): string {
    return String(header || '')
        .replace(/^Bearer\s+/i, '')
        .trim();
}

export interface HealthzPayload {
    ok: true;
    service: 'shiro-relay';
    edition: 'cloudflare';
    version: string;
    protocol: number;
    authRequired: boolean;
    turnEnabled: boolean;
    pushEnabled: boolean;
    locationHint: string | null;
    region?: AutoLocationHint;
}

export function buildHealthPayload(env: RelayEnv, cf?: CfGeoInfo | null): HealthzPayload {
    const hint = String(env.LOCATION_HINT || '').trim().toLowerCase();
    const proto = negotiateProtocol(env.RELAY_PROTOCOL || PROTOCOL);
    const defaultHint = validAutoHint(env.DEFAULT_LOCATION_HINT) || 'apac';
    const region = hint === 'auto' ? selectLocationHint(cf, defaultHint) : undefined;
    return {
        ok: true,
        service: 'shiro-relay',
        edition: 'cloudflare',
        version: VERSION,
        protocol: proto,
        authRequired: gated(env),
        turnEnabled: isTurnConfigured(env),
        pushEnabled: isPushConfigured(env),
        locationHint: hint || null,
        ...(region ? { region } : {}),
    };
}
