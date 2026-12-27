// Token-bucket rate limiter for TURN, agent registrations, and push frames.

export type RateLimitLane = 'turn' | 'agent' | 'push';

export interface BucketEntry {
    tokens: number;
    time: number;
    expires: number;
}

const LIMITS: Record<RateLimitLane, readonly [capacity: number, periodMs: number]> = {
    turn: [10, 3_600_000],
    agent: [120, 60_000],
    push: [60, 60_000],
};

const MAX_ENTRIES = 20_000;

export class Buckets {
    entries: Map<string, BucketEntry> = new Map();

    take(lane: RateLimitLane, subject: string, now: number = Date.now()): boolean {
        const id = `${lane}:${subject}`;
        const [capacity, period] = LIMITS[lane];
        const old = this.entries.get(id);
        const tokens = old ? Math.min(capacity, old.tokens + (Math.max(now - old.time, 0) * capacity) / period) : capacity;
        if (tokens < 1) return false;
        if (!old && this.entries.size >= MAX_ENTRIES) {
            for (const [key, entry] of this.entries) {
                if (entry.expires <= now) this.entries.delete(key);
            }
            if (this.entries.size >= MAX_ENTRIES) return false;
        }
        this.entries.set(id, { tokens: tokens - 1, time: now, expires: now + period });
        return true;
    }
}

export const buckets = new Buckets();

// Workers test bindings and internal fetches can lack a platform-verified IP.
// The subject quota still applies. Never trust a caller-supplied forwarding header.
export function clientBucket(headers: Headers, tunnelHash?: string): string | null {
    const ip = headers.get('CF-Connecting-IP')?.trim();
    if (ip) return `ip:${ip}`;
    if (tunnelHash) return `tunnel:${tunnelHash}`;
    return null;
}
