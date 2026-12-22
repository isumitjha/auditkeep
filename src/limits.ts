import { ApiError } from "./errors.ts";

const MINUTE = 60_000;

/** [how many, per how many milliseconds]. API keys have their own limit, set in the settings. */
export const LIMITS = {
    loginIp: [10, 15 * MINUTE],
    loginEmail: [5, 15 * MINUTE],
    /** Wrong codes after a right password, per account from every address together. */
    codeAccount: [10, 15 * MINUTE],
    viewer: [300, MINUTE],
} as const satisfies Record<string, readonly [number, number]>;

export type LimitName = keyof typeof LIMITS | "key";

/**
 * The key an address is limited under. IPv6 users usually hold a whole /64, so the limit applies
 * to the /64; IPv4 addresses (also IPv4-mapped IPv6) count one by one.
 */
export function ipKey(ip: string): string {
    const v4 = /^(?:::ffff:)?(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
    if (v4) return v4[1] as string;
    if (!ip.includes(":")) return ip;
    const [head = "", tail = ""] = ip.toLowerCase().split("%")[0]?.split("::") ?? [];
    const left = head === "" ? [] : head.split(":");
    const right = tail === "" ? [] : tail.split(":");
    const groups = ip.includes("::")
        ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right]
        : left;
    return `${groups
        .slice(0, 4)
        .map((g) => g.replace(/^0+(?=.)/, ""))
        .join(":")}::/64`;
}

/**
 * Fixed-window counters kept in memory. One process serves everything, so this is exact for
 * the process; the counters start again after a restart.
 */
export class Limiter {
    private readonly windows = new Map<string, { count: number; resetAt: number }>();
    private readonly now: () => number;

    constructor(now: () => number = Date.now) {
        this.now = now;
    }

    private window(name: LimitName, key: string, limit?: readonly [number, number]) {
        const [max, windowMs] = limit ?? (name === "key" ? [0, MINUTE] : LIMITS[name]);
        const now = this.now();
        const id = `${name}\u0000${key}`;
        let w = this.windows.get(id);
        if (w === undefined || w.resetAt <= now) {
            w = { count: 0, resetAt: now + windowMs };
            this.windows.set(id, w);
            if (this.windows.size > 50_000) this.prune(now);
        }
        const tooMany = () =>
            new ApiError(
                429,
                "too many requests; try again later",
                Math.ceil((w.resetAt - now) / 1000),
            );
        return { w, max, tooMany };
    }

    /** Counts one hit for `key`; throws 429 once it is over the limit. */
    take(name: LimitName, key: string, limit?: readonly [number, number]): void {
        const { w, max, tooMany } = this.window(name, key, limit);
        w.count++;
        if (w.count > max) throw tooMany();
    }

    /** Throws 429 if `key` has used up its limit, without counting this call. */
    check(name: LimitName, key: string): void {
        const { w, max, tooMany } = this.window(name, key);
        if (w.count >= max) throw tooMany();
    }

    /** Counts one hit for `key` without refusing it; `check` refuses the next ones. */
    count(name: LimitName, key: string): void {
        this.window(name, key).w.count++;
    }

    private prune(now: number): void {
        for (const [id, w] of this.windows) if (w.resetAt <= now) this.windows.delete(id);
    }
}
