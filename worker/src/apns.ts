// APNs delivery for Shiro Relay (Workers edition, WebCrypto + HTTP/2 fetch).

import type { RelayEnv } from './shared.ts';

export const TOKEN_TTL_MS = 45 * 60 * 1000;
const HOSTS = { production: 'api.push.apple.com', development: 'api.sandbox.push.apple.com' } as const;
const MAX_BATCH = 64;

const apnsEncoder = new TextEncoder();
const DEVICE_TOKEN_RE = /^[0-9a-f]{64,200}$/;

export interface ApnsTokenRecord {
    token: string;
    at: number;
}

export interface ApnsTokenSource {
    token(): Promise<string>;
    refresh(rejected: string): Promise<string>;
}

export interface PushNotification {
    token?: string;
    environment?: string;
    platform?: string;
    topic?: string;
    collapseId?: string;
    pushType?: string;
    priority?: number;
    payload?: Record<string, unknown>;
}

export interface PushDeliveryResult {
    token: string;
    status: number;
    reason?: string;
}

function b64url(bytes: ArrayBuffer | Uint8Array): string {
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let bin = '';
    for (let i = 0; i < view.length; i++) bin += String.fromCharCode(view[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlText(text: string): string {
    return b64url(apnsEncoder.encode(text));
}

function pemToPkcs8(pem: string): ArrayBuffer {
    const body = String(pem)
        .replace(/\\n/g, '\n')
        .replace(/-----[A-Z ]+-----/g, '')
        .replace(/\s+/g, '');
    const raw = atob(body);
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out.buffer;
}

export class ApnsSigner implements ApnsTokenSource {
    pem: string;
    keyId: string;
    teamId: string;
    now: () => number;
    cryptoKey: CryptoKey | null = null;
    cached: ApnsTokenRecord | null = null;
    inflight: Promise<ApnsTokenRecord> | null = null;

    constructor(options: { key: string; keyId: string; teamId: string; now?: () => number }) {
        const { key, keyId, teamId, now = Date.now } = options;
        if (!key || !keyId || !teamId) throw new Error('APNs signer needs key, keyId and teamId');
        this.pem = key;
        this.keyId = keyId;
        this.teamId = teamId;
        this.now = now;
    }

    async current(): Promise<ApnsTokenRecord> {
        if (this.cached && this.now() - this.cached.at < TOKEN_TTL_MS) return this.cached;
        return this.mintOnce();
    }

    async token(): Promise<string> {
        return (await this.current()).token;
    }

    async refresh(rejected: string): Promise<string> {
        if (this.cached && this.cached.token === rejected) this.cached = null;
        return (await this.current()).token;
    }

    mintOnce(): Promise<ApnsTokenRecord> {
        if (!this.inflight) {
            this.inflight = this.mint().finally(() => {
                this.inflight = null;
            });
        }
        return this.inflight;
    }

    async mint(): Promise<ApnsTokenRecord> {
        const now = this.now();
        if (!this.cryptoKey) {
            this.cryptoKey = await crypto.subtle.importKey(
                'pkcs8',
                pemToPkcs8(this.pem),
                { name: 'ECDSA', namedCurve: 'P-256' },
                false,
                ['sign']
            );
        }
        const header = b64urlText(JSON.stringify({ alg: 'ES256', kid: this.keyId }));
        const claims = b64urlText(JSON.stringify({ iss: this.teamId, iat: Math.floor(now / 1000) }));
        const signingInput = `${header}.${claims}`;
        const sig = await crypto.subtle.sign(
            { name: 'ECDSA', hash: 'SHA-256' },
            this.cryptoKey,
            apnsEncoder.encode(signingInput)
        );
        this.cached = { token: `${signingInput}.${b64url(sig)}`, at: now };
        return this.cached;
    }
}

export class SharedApnsToken implements ApnsTokenSource {
    fetchToken: (rejected: string | null) => Promise<ApnsTokenRecord | null>;
    now: () => number;
    cached: ApnsTokenRecord | null = null;
    inflight: Promise<ApnsTokenRecord> | null = null;

    constructor(
        fetchToken: (rejected: string | null) => Promise<ApnsTokenRecord | null>,
        options: { now?: () => number } = {}
    ) {
        this.fetchToken = fetchToken;
        this.now = options.now ?? Date.now;
    }

    async token(): Promise<string> {
        if (this.cached && this.now() - this.cached.at < TOKEN_TTL_MS) return this.cached.token;
        return (await this.load(null)).token;
    }

    async refresh(rejected: string): Promise<string> {
        if (this.inflight) await this.inflight.catch(() => {});
        if (this.cached && this.cached.token !== rejected && this.now() - this.cached.at < TOKEN_TTL_MS) {
            return this.cached.token;
        }
        return (await this.load(rejected)).token;
    }

    load(rejected: string | null): Promise<ApnsTokenRecord> {
        if (!this.inflight) {
            this.inflight = (async () => {
                const got = await this.fetchToken(rejected);
                if (!got || typeof got.token !== 'string' || typeof got.at !== 'number') {
                    throw new Error('APNs token source returned no token');
                }
                this.cached = { token: got.token, at: got.at };
                return this.cached;
            })().finally(() => {
                this.inflight = null;
            });
        }
        return this.inflight;
    }
}

export function isExpiredProviderToken(result: { status?: number; reason?: string } | null | undefined): boolean {
    return result?.status === 403 && result.reason === 'ExpiredProviderToken';
}

export function apnsSignerFromEnv(env: RelayEnv): ApnsSigner | null {
    const key = env.APNS_KEY;
    if (!key) return null;
    return new ApnsSigner({ key, keyId: env.APNS_KEY_ID || '', teamId: env.APNS_TEAM_ID || '' });
}

export function apnsHost(environment: string | undefined): string {
    return HOSTS[environment === 'development' ? 'development' : 'production'];
}

export function apnsTopic(env: RelayEnv): string {
    return env.APNS_TOPICS || env.APNS_TOPIC || 'app.shirointelligence.shiro';
}

export function validateNotification(n: PushNotification | null | undefined): string | null {
    if (!n || typeof n !== 'object') return 'BadNotification';
    if (typeof n.token !== 'string' || !DEVICE_TOKEN_RE.test(n.token)) return 'BadDeviceToken';
    if (!n.payload || typeof n.payload !== 'object') return 'PayloadEmpty';
    if (apnsEncoder.encode(JSON.stringify(n.payload)).length > 4096) return 'PayloadTooLarge';
    return null;
}

export function prepareNotification(n: PushNotification | null | undefined): { error: string | null; body: string } {
    if (!n || typeof n !== 'object') return { error: 'BadNotification', body: '' };
    if (typeof n.token !== 'string' || !DEVICE_TOKEN_RE.test(n.token)) return { error: 'BadDeviceToken', body: '' };
    if (!n.payload || typeof n.payload !== 'object') return { error: 'PayloadEmpty', body: '' };
    const body = JSON.stringify(n.payload);
    if (apnsEncoder.encode(body).length > 4096) return { error: 'PayloadTooLarge', body: '' };
    return { error: null, body };
}

export function apnsRequestHeaders(token: string, topicList: string, n: PushNotification): Record<string, string> {
    const topics = topicList
        .split(',')
        .map(t => t.trim())
        .filter(Boolean);
    const selected = typeof n.topic === 'string' && topics.includes(n.topic) ? n.topic : topics[0] || '';
    const headers: Record<string, string> = {
        authorization: `bearer ${token}`,
        'apns-topic': n.pushType === 'liveactivity' ? `${selected}.push-type.liveactivity` : selected,
        'apns-push-type':
            n.pushType === 'liveactivity' ? 'liveactivity' : n.pushType === 'background' ? 'background' : 'alert',
        'apns-priority': n.pushType === 'background' || n.priority === 5 ? '5' : '10',
        'content-type': 'application/json',
    };
    if (typeof n.collapseId === 'string' && n.collapseId) {
        headers['apns-collapse-id'] = n.collapseId.slice(0, 64);
    }
    return headers;
}

export function clampBatch<T>(notifications: unknown): T[] {
    return Array.isArray(notifications) ? (notifications.slice(0, MAX_BATCH) as T[]) : [];
}

export function resultFromResponse(status: number, bodyText: string): { status: number; reason?: string } {
    if (status === 200) return { status };
    let reason: unknown;
    try {
        reason = (JSON.parse(bodyText || '{}') as { reason?: unknown }).reason;
    } catch {
        /* not JSON */
    }
    return { status, reason: typeof reason === 'string' ? reason : undefined };
}

const verifiedTokens = new WeakMap<ApnsTokenSource, string>();

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export async function sendWithFetch(
    signer: ApnsTokenSource,
    topic: string,
    notifications: PushNotification[],
    fetchImpl: FetchLike = fetch
): Promise<PushDeliveryResult[]> {
    const batch = clampBatch<PushNotification>(notifications);
    const prepared = batch.map(n => ({ n, ...prepareNotification(n) }));
    const results = new Array<PushDeliveryResult>(batch.length);

    const deliverOne = async (
        item: { n: PushNotification; error: string | null; body: string },
        authOverride?: string
    ): Promise<PushDeliveryResult> => {
        const { n, error, body } = item;
        if (error) return { token: typeof n?.token === 'string' ? n.token : '', status: 400, reason: error };
        const deviceToken = n.token as string;
        try {
            const post = async (auth: string): Promise<{ status: number; reason?: string }> => {
                const res = await fetchImpl(`https://${apnsHost(n.environment)}/3/device/${deviceToken}`, {
                    method: 'POST',
                    headers: apnsRequestHeaders(auth, topic, n),
                    body,
                });
                if (res.status === 200) {
                    res.body?.cancel?.().catch(() => {});
                    return { status: 200 };
                }
                return resultFromResponse(res.status, await res.text());
            };
            let auth = authOverride ?? (await signer.token());
            let result = await post(auth);
            if (isExpiredProviderToken(result)) {
                auth = await signer.refresh(auth);
                result = await post(auth);
            }
            if (!isExpiredProviderToken(result) && result.status > 0) {
                verifiedTokens.set(signer, auth);
            }
            return { token: deviceToken, ...result };
        } catch (err) {
            return { token: deviceToken, status: 0, reason: err instanceof Error ? err.message : String(err) };
        }
    };

    const firstValidIdx = prepared.findIndex(p => !p.error);
    if (firstValidIdx === -1) {
        return prepared.map(p => ({
            token: typeof p.n?.token === 'string' ? p.n.token : '',
            status: 400,
            reason: p.error ?? 'BadNotification',
        }));
    }
    const currentAuth = await signer.token();
    const alreadyVerified = verifiedTokens.get(signer) === currentAuth;
    if (!alreadyVerified && prepared.length > 1) {
        results[firstValidIdx] = await deliverOne(prepared[firstValidIdx], currentAuth);
        const freshAuth = await signer.token();
        await Promise.all(
            prepared.map(async (item, idx) => {
                if (idx === firstValidIdx) return;
                results[idx] = await deliverOne(item, freshAuth);
            })
        );
        return results;
    }
    return Promise.all(prepared.map(item => deliverOne(item, currentAuth)));
}
