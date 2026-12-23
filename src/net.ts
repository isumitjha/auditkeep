import { lookup } from "node:dns/promises";
import { request as httpRequest, type RequestOptions } from "node:http";
import { request as httpsRequest } from "node:https";
import { BlockList, isIP } from "node:net";

// Outgoing requests for streams. Stream URLs come from tenants, so every request is checked
// before it is sent: https only, no credentials in the URL, and every address the host name
// resolves to must be public. The connection then goes to the address that was checked (the
// lookup is pinned), so a DNS answer that changes between the check and the connection can't
// point it at this machine or its network. Redirects are refused unless a stream allows them,
// and each hop is checked again.

export interface Address {
    address: string;
    family: 4 | 6;
}
export type Resolver = (host: string) => Promise<Address[]>;

export interface OutRequest {
    method: "POST" | "PUT";
    url: URL;
    headers: Record<string, string>;
    body: string;
}
export interface OutResponse {
    status: number;
    location: string | null;
    body: string;
}
/** Sends one request to exactly `to`, whatever the URL's host name resolves to. */
export type Transport = (req: OutRequest, to: Address, timeoutMs: number) => Promise<OutResponse>;

export interface NetDeps {
    resolve: Resolver;
    transport: Transport;
}

/** A delivery that failed; the message is shown as the stream's last error. */
export class DeliveryError extends Error {}

// Two lists, one per family: a BlockList also matches IPv4 addresses against IPv6 rules
// through their mapped form, and ::/8 below would then block every IPv4 address.
const BLOCKED_V4 = new BlockList();
const BLOCKED_V6 = new BlockList();
for (const [net, bits] of [
    ["0.0.0.0", 8],
    ["10.0.0.0", 8],
    ["100.64.0.0", 10],
    ["127.0.0.0", 8],
    ["169.254.0.0", 16],
    ["172.16.0.0", 12],
    ["192.0.0.0", 24],
    ["192.0.2.0", 24],
    ["192.88.99.0", 24],
    ["192.168.0.0", 16],
    ["198.18.0.0", 15],
    ["198.51.100.0", 24],
    ["203.0.113.0", 24],
    ["224.0.0.0", 4],
    ["240.0.0.0", 4],
] as const)
    BLOCKED_V4.addSubnet(net, bits, "ipv4");
// ::/8 covers the unspecified and loopback addresses and every IPv4-mapped or -compatible form.
for (const [net, bits] of [
    ["::", 8],
    ["64:ff9b::", 96],
    ["64:ff9b:1::", 48],
    ["100::", 64],
    ["2001::", 23],
    ["2001:db8::", 32],
    ["2002::", 16],
    ["fc00::", 7],
    ["fe80::", 10],
    ["fec0::", 10],
    ["ff00::", 8],
] as const)
    BLOCKED_V6.addSubnet(net, bits, "ipv6");

/** Whether an address is on the public internet: not private, loopback, link-local or reserved. */
export function isPublicIp(ip: string): boolean {
    const family = isIP(ip);
    if (family === 0) return false;
    return family === 4 ? !BLOCKED_V4.check(ip, "ipv4") : !BLOCKED_V6.check(ip, "ipv6");
}

/** A URL's host name as the checks compare it: lower case, an IPv6 address without brackets. */
export const hostOf = (url: URL) => url.hostname.replace(/^\[|\]$/g, "").toLowerCase();

/** Checks a stream URL without resolving it: the scheme, credentials and literal addresses. */
export function checkUrl(url: URL, privateHosts: readonly string[]): void {
    const host = hostOf(url);
    const allowed = privateHosts.includes(host);
    if (url.protocol !== "https:" && !(allowed && url.protocol === "http:"))
        throw new DeliveryError("stream URLs must use https");
    if (url.username !== "" || url.password !== "")
        throw new DeliveryError("stream URLs can't carry a user name or password");
    if (!allowed && (host === "localhost" || host.endsWith(".localhost")))
        throw new DeliveryError("stream URLs can't point at this machine");
    if (!allowed && isIP(host) !== 0 && !isPublicIp(host))
        throw new DeliveryError(`${host} is a private, loopback or link-local address`);
}

/** The checked address to connect to for `url`. */
export async function pinnedAddress(
    url: URL,
    deps: NetDeps,
    privateHosts: readonly string[],
): Promise<Address> {
    checkUrl(url, privateHosts);
    const host = hostOf(url);
    const literal = isIP(host);
    let addresses: Address[];
    if (literal !== 0) addresses = [{ address: host, family: literal as 4 | 6 }];
    else {
        try {
            addresses = await deps.resolve(host);
        } catch (err) {
            throw new DeliveryError(
                `${host} did not resolve (${err instanceof Error ? err.message : String(err)})`,
            );
        }
    }
    const first = addresses[0];
    if (first === undefined) throw new DeliveryError(`${host} did not resolve`);
    if (!privateHosts.includes(host)) {
        const bad = addresses.find((a) => !isPublicIp(a.address));
        if (bad !== undefined)
            throw new DeliveryError(
                `${host} resolves to ${bad.address}, a private, loopback or link-local address`,
            );
    }
    return first;
}

const MAX_REDIRECTS = 3;
/** Headers that carry a credential: dropped when a redirect leaves the original origin. */
const CREDENTIAL_HEADERS = ["authorization", "dd-api-key"];

/** Sends a request through the checks above, following redirects only when allowed. */
export async function send(
    req: OutRequest,
    deps: NetDeps,
    o: { privateHosts: readonly string[]; followRedirects: boolean; timeoutMs?: number },
): Promise<OutResponse & { url: URL; redirected: boolean }> {
    let current = req;
    // One deadline for the whole request, every redirect included.
    const deadline = Date.now() + (o.timeoutMs ?? 30_000);
    for (let hop = 0; ; hop++) {
        const to = await pinnedAddress(current.url, deps, o.privateHosts);
        const left = deadline - Date.now();
        if (left <= 0) throw new DeliveryError(`request to ${current.url.host} timed out`);
        let res: OutResponse;
        try {
            res = await deps.transport(current, to, left);
        } catch (err) {
            throw new DeliveryError(
                `request to ${current.url.host} failed: ${err instanceof Error ? err.message : String(err)}`,
            );
        }
        // The URL that answered: after a redirect, not the one the stream names.
        if (res.status < 300 || res.status > 399)
            return { ...res, url: current.url, redirected: hop > 0 };
        if (!o.followRedirects)
            throw new DeliveryError(
                `${current.url.host} answered with a redirect (${res.status}); this stream does not follow redirects`,
            );
        if (res.status !== 307 && res.status !== 308)
            throw new DeliveryError(
                `${current.url.host} answered ${res.status}; only 307 and 308 redirects keep the request intact`,
            );
        if (res.location === null) throw new DeliveryError(`a ${res.status} without a location`);
        if (hop >= MAX_REDIRECTS) throw new DeliveryError("too many redirects");
        let next: URL;
        try {
            next = new URL(res.location, current.url);
        } catch {
            throw new DeliveryError("a redirect to an address that is not a URL");
        }
        const headers = { ...current.headers };
        if (next.origin !== current.url.origin)
            for (const h of CREDENTIAL_HEADERS) delete headers[h];
        current = { ...current, url: next, headers };
    }
}

export const dnsResolver: Resolver = async (host) => {
    let timer: NodeJS.Timeout | undefined;
    const timeout = new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error("DNS lookup timed out")), 5_000);
    });
    try {
        const found = await Promise.race([lookup(host, { all: true, verbatim: true }), timeout]);
        return found.map((a) => ({ address: a.address, family: a.family === 6 ? 6 : 4 }));
    } finally {
        clearTimeout(timer);
    }
};

const MAX_RESPONSE_BYTES = 64 * 1024;

/**
 * A DNS lookup that always answers with the checked address (to every kind of question Node
 * asks, happy eyeballs included). It answers on the next tick, as a real lookup does: answering
 * inside connect() lets a connection that fails at once (an IPv6 address without a route) fail
 * before the request has its error handler, and the process would exit.
 */
export const pinnedLookup =
    (to: Address) => (_host: string, opts: { all?: boolean }, cb: (...a: unknown[]) => void) =>
        process.nextTick(() =>
            opts.all
                ? cb(null, [{ address: to.address, family: to.family }])
                : cb(null, to.address, to.family),
        );

/** Opens a request's connection from its options, the pinned lookup included. */
export type Connect = NonNullable<RequestOptions["createConnection"]>;

/**
 * node:http(s) with the connection pinned to the checked address. TLS still checks the name.
 * `connect` replaces node's own connection, so tests can run it without a network.
 */
export const httpTransport = (
    req: OutRequest,
    to: Address,
    timeoutMs: number,
    connect?: Connect,
): Promise<OutResponse> =>
    new Promise((resolve, reject) => {
        const send = req.url.protocol === "https:" ? httpsRequest : httpRequest;
        let r: ReturnType<typeof send>;
        try {
            r = send(
                req.url,
                {
                    method: req.method,
                    headers: {
                        ...req.headers,
                        "content-length": String(Buffer.byteLength(req.body)),
                    },
                    ...(connect === undefined ? { agent: false } : { createConnection: connect }),
                    lookup: pinnedLookup(to) as never,
                },
                (res) => {
                    const chunks: Buffer[] = [];
                    let size = 0;
                    res.on("data", (c: Buffer) => {
                        size += c.length;
                        if (size <= MAX_RESPONSE_BYTES) chunks.push(c);
                    });
                    res.on("end", () => {
                        clearTimeout(timer);
                        const location = res.headers.location;
                        resolve({
                            status: res.statusCode ?? 0,
                            location: typeof location === "string" ? location : null,
                            body: Buffer.concat(chunks).toString("utf8"),
                        });
                    });
                    res.on("error", reject);
                },
            );
        } catch (err) {
            reject(err);
            return;
        }
        const timer = setTimeout(() => r.destroy(new Error("timed out")), timeoutMs);
        const fail = (err: Error) => {
            clearTimeout(timer);
            reject(err);
        };
        r.on("error", fail);
        // The socket's own errors too: with no listener, one would stop the process.
        r.on("socket", (socket) => socket.on("error", fail));
        r.end(req.body);
    });

export const realNet: NetDeps = { resolve: dnsResolver, transport: httpTransport };
