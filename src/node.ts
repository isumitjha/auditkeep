import { createServer, type IncomingHttpHeaders, type Server } from "node:http";
import { Readable, type Writable } from "node:stream";
import { pipeline } from "node:stream/promises";

/** A batch of events, a form or a JSON call: anything larger is refused before it is all in memory. */
export const MAX_BODY_BYTES = 1024 * 1024;

export class BodyTooLarge extends Error {}

export async function readBody(
    chunks: AsyncIterable<Buffer | string>,
    limit = MAX_BODY_BYTES,
): Promise<Buffer> {
    const parts: Buffer[] = [];
    let size = 0;
    for await (const c of chunks) {
        const b = typeof c === "string" ? Buffer.from(c) : c;
        size += b.length;
        if (size > limit) throw new BodyTooLarge(`body larger than ${limit} bytes`);
        parts.push(b);
    }
    return Buffer.concat(parts);
}

export interface IncomingLike extends AsyncIterable<Buffer | string> {
    method?: string | undefined;
    url?: string | undefined;
    headers: IncomingHttpHeaders;
    socket?: { remoteAddress?: string | undefined };
}

/**
 * The client's IP. Behind a reverse proxy (`trustProxy`), the address the proxy saw is the last
 * entry it appended to X-Forwarded-For; entries before it come from the client and can be forged.
 */
export function clientIp(msg: IncomingLike, trustProxy: boolean): string {
    const direct = msg.socket?.remoteAddress ?? "unknown";
    if (!trustProxy) return direct;
    const header = msg.headers["x-forwarded-for"];
    const value = Array.isArray(header) ? header.join(",") : (header ?? "");
    const last = value
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
        .pop();
    return last ?? direct;
}

/**
 * A WHATWG Request from Node's request. The URL is built on the configured base URL, never on
 * the Host header, so a forged Host can't change links or redirects.
 */
export async function toRequest(msg: IncomingLike, baseUrl: string): Promise<Request> {
    const method = msg.method ?? "GET";
    const headers = new Headers();
    for (const [k, v] of Object.entries(msg.headers)) {
        if (v === undefined) continue;
        for (const one of Array.isArray(v) ? v : [v]) headers.append(k, one);
    }
    const path = (msg.url ?? "/").startsWith("/") ? (msg.url ?? "/") : "/";
    const body = method === "GET" || method === "HEAD" ? null : await readBody(msg);
    // Concatenated, not resolved: "//other.example/x" must stay a path on this server.
    return new Request(new URL(baseUrl + path), {
        method,
        headers,
        ...(body === null ? {} : { body: new Uint8Array(body) }),
    });
}

export type OutgoingLike = Writable & {
    writeHead(status: number, headers: Record<string, string | string[]>): unknown;
    headersSent?: boolean;
};

/** Writes a Response, streaming its body (downloads can be large). */
export async function writeResponse(
    out: OutgoingLike,
    res: Response,
    head: boolean,
): Promise<void> {
    const headers: Record<string, string | string[]> = {};
    res.headers.forEach((value, key) => {
        if (key !== "set-cookie") headers[key] = value;
    });
    const cookies = res.headers.getSetCookie();
    if (cookies.length > 0) headers["set-cookie"] = cookies;
    out.writeHead(res.status, headers);
    if (head || res.body === null) {
        await res.body?.cancel();
        out.end();
        return;
    }
    await pipeline(Readable.fromWeb(res.body as never), out);
}

export type Handler = (req: Request, ip: string) => Promise<Response>;

export async function serveRequest(
    msg: IncomingLike,
    out: OutgoingLike,
    handle: Handler,
    opts: { baseUrl: string; trustProxy: boolean; log: (m: string) => void },
): Promise<void> {
    try {
        const req = await toRequest(msg, opts.baseUrl);
        await writeResponse(
            out,
            await handle(req, clientIp(msg, opts.trustProxy)),
            req.method === "HEAD",
        );
    } catch (err) {
        if (out.headersSent === true) {
            out.destroy();
            return;
        }
        const tooLarge = err instanceof BodyTooLarge;
        if (!tooLarge)
            opts.log(`request failed: ${err instanceof Error ? err.message : String(err)}`);
        out.writeHead(tooLarge ? 413 : 400, { "content-type": "text/plain", connection: "close" });
        out.end(tooLarge ? "Too large" : "Bad request");
    }
}

/** Serves `handle` over HTTP, with timeouts against slow clients. */
export function listen(
    handle: Handler,
    opts: {
        host: string;
        port: number;
        baseUrl: string;
        trustProxy: boolean;
        log: (m: string) => void;
    },
): Promise<Server> {
    return new Promise((resolve, reject) => {
        const server = createServer((msg, out) => serveRequest(msg, out, handle, opts));
        server.requestTimeout = 120_000;
        server.headersTimeout = 10_000;
        server.on("error", reject);
        server.listen(opts.port, opts.host, () => resolve(server));
    });
}
