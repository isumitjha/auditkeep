import { type Api, type CallResult, validate } from "./api.ts";
import { BY_NAME, isChange } from "./operations.ts";

/**
 * Whether a path parameter can be one URL segment. A URL resolves "." and ".." away, and a
 * slash, backslash or percent sign could split a segment or decode into one: any of them could
 * send a call to another endpoint than its operation's. Empty values would join two slashes.
 */
export function safeSegment(value: unknown): boolean {
    const s = String(value);
    return s !== "" && s !== "." && s !== ".." && !/[/\\%]/.test(s);
}

/** The API as the CLI and the MCP server see it: in this process, or on a server. */
export interface Client {
    call(op: string, params: Record<string, unknown>, fromStrings?: boolean): Promise<CallResult>;
}

/** Straight to the database, as the operator: for commands run on the server itself. */
export class LocalClient implements Client {
    private readonly api: Api;

    constructor(api: Api) {
        this.api = api;
    }

    call(op: string, params: Record<string, unknown>, fromStrings = false): Promise<CallResult> {
        return this.api.call({ kind: "operator" }, "local", op, params, fromStrings);
    }
}

type FetchLike = (url: URL, init: RequestInit) => Promise<Response>;

/** Over HTTP with an API key, acting as that key. */
export class HttpClient implements Client {
    private readonly base: string;
    private readonly token: string;
    private readonly fetch: FetchLike;

    constructor(base: string, token: string, fetchFn: FetchLike = fetch) {
        this.base = base.replace(/\/+$/, "");
        this.token = token;
        this.fetch = fetchFn;
    }

    async call(
        name: string,
        raw: Record<string, unknown>,
        fromStrings = false,
    ): Promise<CallResult> {
        const op = BY_NAME.get(name);
        if (op === undefined)
            return { status: 404, data: { error: `no operation called ${name}` } };
        let checked: ReturnType<typeof validate>;
        try {
            // Checked and typed here too, so command-line strings travel as proper JSON.
            checked = validate(op, raw, fromStrings);
        } catch (err) {
            return { status: 400, data: { error: (err as Error).message } };
        }
        const { params, dryRun } = checked;
        const unsafe = op.params.find((p) => p.in === "path" && !safeSegment(params[p.name]));
        if (unsafe !== undefined)
            return { status: 400, data: { error: `${unsafe.name} can't be part of a URL path` } };
        const path = op.path.replace(/\{(\w+)\}/g, (_m, key: string) =>
            encodeURIComponent(String(params[key])),
        );
        const url = new URL(this.base + path);
        // The URL as it will be sent must still be this operation's: nothing resolved or split.
        const prefix = new URL(this.base).pathname.replace(/\/$/, "");
        const pattern = (prefix + op.path)
            .split(/\{\w+\}/)
            .map((part) => part.replace(/[.*+?^$()|[\]\\]/g, "\\$&"))
            .join("[^/]+");
        if (!new RegExp(`^${pattern}$`).test(url.pathname))
            return { status: 400, data: { error: `${op.name} would not reach its own endpoint` } };
        const body: Record<string, unknown> = {};
        for (const p of op.params) {
            const value = params[p.name];
            if (value === undefined || p.in === "path") continue;
            if (p.in === "query") url.searchParams.set(p.name, String(value));
            else body[p.name] = value;
        }
        if (isChange(op) && dryRun) url.searchParams.set("dryRun", "true");
        const res = await this.fetch(url, {
            method: op.method,
            headers: {
                authorization: `Bearer ${this.token}`,
                "content-type": "application/json",
                accept: "application/json",
            },
            redirect: "error",
            signal: AbortSignal.timeout(30_000),
            ...(isChange(op) ? { body: JSON.stringify(body) } : {}),
        });
        const text = await res.text();
        if (op.file && res.ok)
            return {
                status: res.status,
                data: null,
                file: { name: "", type: res.headers.get("content-type") ?? "", chunks: [text] },
            };
        let data: unknown;
        try {
            data = JSON.parse(text);
        } catch {
            data = { error: text.trim().slice(0, 300) || res.statusText };
        }
        return { status: res.status, data };
    }
}
