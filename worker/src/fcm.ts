// FCM HTTP v1 delivery (Android) for Shiro Relay (Workers edition).

import { clampBatch, type FetchLike, type PushDeliveryResult, type PushNotification } from './apns.ts';
import type { RelayEnv } from './shared.ts';

const SCOPE = 'https://www.googleapis.com/auth/firebase.messaging';
const TOKEN_URL = 'https://oauth2.googleapis.com/token';
export const FCM_EARLY_RENEW_MS = 5 * 60 * 1000;
const MAX_DATA_BYTES = 4000;

const fcmEncoder = new TextEncoder();
const FCM_TOKEN_RE = /^[A-Za-z0-9_:-]{100,4096}$/;

export interface FcmTokenRecord {
    token: string;
    expiresAt: number;
}

export interface FcmTokenSource {
    readonly endpoint: string;
    token(fetchImpl?: FetchLike): Promise<string>;
    refresh?(rejected: string, fetchImpl?: FetchLike): Promise<string>;
}

function b64url(bytes: ArrayBuffer | Uint8Array): string {
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let bin = '';
    for (let i = 0; i < view.length; i++) bin += String.fromCharCode(view[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64urlText(text: string): string {
    return b64url(fcmEncoder.encode(text));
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

export class FcmSender implements FcmTokenSource {
    clientEmail: string;
    pem: string;
    projectId: string;
    now: () => number;
    cryptoKey: CryptoKey | null = null;
    cached: FcmTokenRecord | null = null;
    pending: Promise<FcmTokenRecord> | null = null;

    constructor(options: { clientEmail: string; privateKey: string; projectId: string; now?: () => number }) {
        const { clientEmail, privateKey, projectId, now = Date.now } = options;
        if (!clientEmail || !privateKey || !projectId) {
            throw new Error('FCM sender needs client_email, private_key and project_id');
        }
        this.clientEmail = clientEmail;
        this.pem = privateKey;
        this.projectId = projectId;
        this.now = now;
    }

    async assertion(now: number = this.now()): Promise<string> {
        if (!this.cryptoKey) {
            this.cryptoKey = await crypto.subtle.importKey(
                'pkcs8',
                pemToPkcs8(this.pem),
                { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
                false,
                ['sign']
            );
        }
        const iat = Math.floor(now / 1000);
        const header = b64urlText(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
        const claims = b64urlText(
            JSON.stringify({ iss: this.clientEmail, scope: SCOPE, aud: TOKEN_URL, iat, exp: iat + 3600 })
        );
        const signingInput = `${header}.${claims}`;
        const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', this.cryptoKey, fcmEncoder.encode(signingInput));
        return `${signingInput}.${b64url(sig)}`;
    }

    async current(fetchImpl: FetchLike = fetch): Promise<FcmTokenRecord> {
        const now = this.now();
        if (this.cached && now < this.cached.expiresAt - FCM_EARLY_RENEW_MS) return this.cached;
        if (!this.pending) {
            this.pending = (async () => {
                const res = await fetchImpl(TOKEN_URL, {
                    method: 'POST',
                    headers: { 'content-type': 'application/x-www-form-urlencoded' },
                    body: new URLSearchParams({
                        grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
                        assertion: await this.assertion(now),
                    }).toString(),
                });
                const json = (await res.json().catch(() => ({}))) as {
                    access_token?: unknown;
                    expires_in?: unknown;
                    error?: unknown;
                };
                if (!res.ok || typeof json.access_token !== 'string') {
                    throw new Error(`FCM auth failed: ${res.status} ${String(json.error || '')}`.trim());
                }
                this.cached = { token: json.access_token, expiresAt: now + (Number(json.expires_in) || 3600) * 1000 };
                return this.cached;
            })().finally(() => {
                this.pending = null;
            });
        }
        return this.pending;
    }

    async token(fetchImpl: FetchLike = fetch): Promise<string> {
        return (await this.current(fetchImpl)).token;
    }

    async refresh(rejected: string, fetchImpl: FetchLike = fetch): Promise<string> {
        if (this.cached && this.cached.token === rejected) this.cached = null;
        return (await this.current(fetchImpl)).token;
    }

    get endpoint(): string {
        return `https://fcm.googleapis.com/v1/projects/${this.projectId}/messages:send`;
    }
}

export class SharedFcmSender implements FcmTokenSource {
    projectId: string;
    fetchToken: (rejected: string | null) => Promise<FcmTokenRecord | null>;
    now: () => number;
    cached: FcmTokenRecord | null = null;
    inflight: Promise<FcmTokenRecord> | null = null;

    constructor(options: {
        projectId: string;
        fetchToken: (rejected: string | null) => Promise<FcmTokenRecord | null>;
        now?: () => number;
    }) {
        const { projectId, fetchToken, now = Date.now } = options;
        if (!projectId || typeof fetchToken !== 'function') {
            throw new Error('Shared FCM sender needs projectId and fetchToken');
        }
        this.projectId = projectId;
        this.fetchToken = fetchToken;
        this.now = now;
    }

    async token(): Promise<string> {
        if (this.cached && this.now() < this.cached.expiresAt - FCM_EARLY_RENEW_MS) return this.cached.token;
        return (await this.load(null)).token;
    }

    async refresh(rejected: string): Promise<string> {
        if (this.inflight) await this.inflight.catch(() => {});
        if (this.cached && this.cached.token !== rejected && this.now() < this.cached.expiresAt - FCM_EARLY_RENEW_MS) {
            return this.cached.token;
        }
        return (await this.load(rejected)).token;
    }

    load(rejected: string | null): Promise<FcmTokenRecord> {
        if (!this.inflight) {
            this.inflight = (async () => {
                const got = await this.fetchToken(rejected);
                if (!got || typeof got.token !== 'string' || typeof got.expiresAt !== 'number') {
                    throw new Error('FCM token source returned no token');
                }
                this.cached = { token: got.token, expiresAt: got.expiresAt };
                return this.cached;
            })().finally(() => {
                this.inflight = null;
            });
        }
        return this.inflight;
    }

    get endpoint(): string {
        return `https://fcm.googleapis.com/v1/projects/${this.projectId}/messages:send`;
    }
}

interface ServiceAccountJson {
    client_email?: string;
    private_key?: string;
    project_id?: string;
}

export function fcmSenderFromEnv(env: RelayEnv): FcmSender | null {
    const raw = env.FCM_SERVICE_ACCOUNT;
    if (!raw) return null;
    const sa = (typeof raw === 'string' ? JSON.parse(raw) : raw) as ServiceAccountJson;
    return new FcmSender({
        clientEmail: sa.client_email || '',
        privateKey: sa.private_key || '',
        projectId: env.FCM_PROJECT_ID || sa.project_id || '',
    });
}

export function isAndroid(n: PushNotification | null | undefined): boolean {
    return Boolean(n && typeof n === 'object' && n.platform === 'android');
}

export function validateFcmNotification(n: PushNotification | null | undefined): string | null {
    if (!n || typeof n !== 'object') return 'BadNotification';
    if (typeof n.token !== 'string' || !FCM_TOKEN_RE.test(n.token)) return 'BadDeviceToken';
    const data = n.payload?.data as Record<string, unknown> | undefined;
    if (!data || typeof data !== 'object') return 'PayloadEmpty';
    if (Object.values(data).some(v => typeof v !== 'string')) return 'BadPayload';
    if (fcmEncoder.encode(JSON.stringify(data)).length > MAX_DATA_BYTES) return 'PayloadTooLarge';
    return null;
}

export function fcmMessage(n: PushNotification): {
    message: { token: string | undefined; data: unknown; android: { priority: string; ttl: string; collapse_key?: string } };
} {
    const android: { priority: string; ttl: string; collapse_key?: string } = { priority: 'HIGH', ttl: '86400s' };
    if (typeof n.collapseId === 'string' && n.collapseId) android.collapse_key = n.collapseId.slice(0, 64);
    return { message: { token: n.token, data: n.payload?.data, android } };
}

export function fcmResult(status: number, bodyText: string): { status: number; reason?: string } {
    if (status === 200) return { status };
    let reason: unknown;
    try {
        const parsed = JSON.parse(bodyText || '{}') as {
            error?: { status?: unknown; details?: Array<{ errorCode?: unknown }> };
        };
        const err = parsed.error || {};
        const detail = (err.details || []).find(d => typeof d?.errorCode === 'string');
        reason = detail?.errorCode || err.status;
    } catch {
        /* not JSON */
    }
    return { status, reason: typeof reason === 'string' ? reason : undefined };
}

export function prepareFcmNotification(n: PushNotification | null | undefined): { error: string | null; body: string } {
    if (!n || typeof n !== 'object') return { error: 'BadNotification', body: '' };
    if (typeof n.token !== 'string' || !FCM_TOKEN_RE.test(n.token)) return { error: 'BadDeviceToken', body: '' };
    const data = n.payload?.data as Record<string, unknown> | undefined;
    if (!data || typeof data !== 'object') return { error: 'PayloadEmpty', body: '' };
    for (const k in data) {
        if (Object.prototype.hasOwnProperty.call(data, k) && typeof data[k] !== 'string') {
            return { error: 'BadPayload', body: '' };
        }
    }
    const dataJson = JSON.stringify(data);
    if (fcmEncoder.encode(dataJson).length > MAX_DATA_BYTES) return { error: 'PayloadTooLarge', body: '' };
    const androidJson =
        typeof n.collapseId === 'string' && n.collapseId
            ? `{"priority":"HIGH","ttl":"86400s","collapse_key":${JSON.stringify(n.collapseId.slice(0, 64))}}`
            : '{"priority":"HIGH","ttl":"86400s"}';
    return {
        error: null,
        body: `{"message":{"token":${JSON.stringify(n.token)},"data":${dataJson},"android":${androidJson}}}`,
    };
}

export async function sendFcm(
    sender: FcmTokenSource,
    notifications: PushNotification[],
    fetchImpl: FetchLike = fetch
): Promise<PushDeliveryResult[]> {
    const endpoint = sender.endpoint;
    const prepared = notifications.map(n => ({ n, ...prepareFcmNotification(n) }));
    const hasValid = prepared.some(p => !p.error);
    if (!hasValid) {
        return prepared.map(p => ({
            token: typeof p.n?.token === 'string' ? p.n.token : '',
            status: 400,
            reason: p.error ?? 'BadNotification',
        }));
    }
    let sharedAuth: string | null = null;
    let authErr: string | null = null;
    try {
        sharedAuth = await sender.token(fetchImpl);
    } catch (err) {
        authErr = err instanceof Error ? err.message : String(err);
    }
    return Promise.all(
        prepared.map(async ({ n, error, body }): Promise<PushDeliveryResult> => {
            if (error) return { token: typeof n?.token === 'string' ? n.token : '', status: 400, reason: error };
            const deviceToken = n.token as string;
            if (authErr !== null || sharedAuth === null) return { token: deviceToken, status: 0, reason: authErr ?? 'AuthError' };
            try {
                const post = async (auth: string): Promise<{ status: number; reason?: string }> => {
                    const res = await fetchImpl(endpoint, {
                        method: 'POST',
                        headers: { authorization: `Bearer ${auth}`, 'content-type': 'application/json' },
                        body,
                    });
                    if (res.status === 200) {
                        res.body?.cancel?.().catch(() => {});
                        return { status: 200 };
                    }
                    return fcmResult(res.status, await res.text());
                };
                let result = await post(sharedAuth);
                if (result.status === 401 && typeof sender.refresh === 'function') {
                    const fresh = await sender.refresh(sharedAuth, fetchImpl);
                    result = await post(fresh);
                }
                return { token: deviceToken, ...result };
            } catch (err) {
                return { token: deviceToken, status: 0, reason: err instanceof Error ? err.message : String(err) };
            }
        })
    );
}

export async function deliverPush(
    notifications: unknown,
    options: {
        sendApns: ((list: PushNotification[]) => Promise<PushDeliveryResult[]>) | null;
        fcm: FcmTokenSource | null;
        fetchImpl?: FetchLike;
    }
): Promise<PushDeliveryResult[]> {
    const { sendApns, fcm, fetchImpl = fetch } = options;
    const all: PushNotification[] = Array.isArray(notifications) ? (notifications as PushNotification[]) : [];
    const batch = clampBatch<PushNotification>(all);
    const ios = batch.filter(n => !isAndroid(n));
    const android = batch.filter(isAndroid);
    const unsupported = (list: PushNotification[], reason: string): PushDeliveryResult[] =>
        list.map(n => ({ token: typeof n?.token === 'string' ? n.token : '', status: 0, reason }));

    const [iosResults, androidResults] = await Promise.all([
        ios.length ? (sendApns ? sendApns(ios) : unsupported(ios, 'ApnsUnsupported')) : [],
        android.length ? (fcm ? sendFcm(fcm, android, fetchImpl) : unsupported(android, 'FcmUnsupported')) : [],
    ]);
    let i = 0;
    let a = 0;
    const results: PushDeliveryResult[] = batch.map(n => (isAndroid(n) ? androidResults[a++] : iosResults[i++]));
    for (const n of all.slice(batch.length)) {
        results.push({ token: typeof n?.token === 'string' ? n.token : '', status: 0, reason: 'BatchTooLarge' });
    }
    return results;
}
