// Asymmetric JWT verification (EdDSA / ES256 via RELAY_JWKS) and revocation lists.

const utf8 = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

export interface JwtClaims {
    aud?: string;
    sub?: string;
    jti?: string;
    exp?: number;
    nbf?: number;
    iat?: number;
    [key: string]: unknown;
}

export interface AuthEnv {
    RELAY_JWKS?: string;
    REVOKED_JTI?: string;
    REVOKED_SUB?: string;
}

interface JwkEntry extends JsonWebKey {
    kid?: string;
    alg?: string;
    d?: string;
}

interface JwksDocument {
    keys?: JwkEntry[];
}

function decodeB64Url(value: string): Uint8Array {
    if (!/^[a-zA-Z0-9_-]+$/.test(value)) throw new Error('Invalid JWT');
    const padded = value.replaceAll('-', '+').replaceAll('_', '/');
    const raw = atob(padded + '='.repeat((4 - (padded.length % 4)) % 4));
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out;
}

function decodeJson<T>(value: string): T {
    return JSON.parse(utf8Decoder.decode(decodeB64Url(value))) as T;
}

function isListed(items: string | undefined, value: unknown): boolean {
    if (typeof value !== 'string' || !value || !items) return false;
    return items
        .split(',')
        .map(x => x.trim())
        .filter(Boolean)
        .includes(value);
}

export function revoked(env: AuthEnv, claims: JwtClaims): boolean {
    return isListed(env.REVOKED_JTI, claims.jti) || isListed(env.REVOKED_SUB, claims.sub);
}

export async function verifyAsymmetric(env: AuthEnv, token: unknown): Promise<JwtClaims | null> {
    try {
        if (!env.RELAY_JWKS || typeof token !== 'string' || token.length > 8192) return null;
        const parts = token.split('.');
        if (parts.length !== 3) return null;
        const header = decodeJson<{ kid?: string; alg?: string }>(parts[0]);
        const { kid, alg } = header;
        if (!kid || (alg !== 'EdDSA' && alg !== 'ES256')) return null;

        const jwks = JSON.parse(env.RELAY_JWKS) as JwksDocument;
        const key = (jwks.keys || []).find(
            k => k.kid === kid && (k.alg === alg || (alg === 'EdDSA' && k.alg === 'Ed25519')) && !k.d
        );
        if (!key) return null;

        const algorithm =
            alg === 'EdDSA'
                ? ({ name: 'Ed25519' } as const)
                : ({ name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const);
        const { alg: _declared, ...material } = key;
        const pub = await crypto.subtle.importKey('jwk', material, algorithm, false, ['verify']);
        const sig = decodeB64Url(parts[2]);
        const data = utf8.encode(`${parts[0]}.${parts[1]}`);
        const valid = await crypto.subtle.verify(algorithm, pub, sig as BufferSource, data as BufferSource);
        if (!valid) return null;

        const claims = decodeJson<JwtClaims>(parts[1]);
        const now = Math.floor(Date.now() / 1000);
        if (
            claims.aud !== 'shiro-relay' ||
            typeof claims.sub !== 'string' ||
            !claims.sub ||
            typeof claims.jti !== 'string' ||
            !claims.jti ||
            !Number.isSafeInteger(claims.exp) ||
            (claims.exp as number) <= now ||
            (claims.nbf != null && (!Number.isSafeInteger(claims.nbf) || (claims.nbf as number) > now)) ||
            revoked(env, claims)
        ) {
            return null;
        }
        return claims;
    } catch {
        return null;
    }
}
