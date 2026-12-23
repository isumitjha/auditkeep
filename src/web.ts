import type { Api, CallResult, FileOut } from "./api.ts";
import { localPath, newSecret } from "./auth.ts";
import { adminById, signIn } from "./core/admins.ts";
import type { P, Principal } from "./core/context.ts";
import { ApiError } from "./errors.ts";
import { ipKey } from "./limits.ts";
import { buildOpenApi } from "./openapi.ts";
import { isChange } from "./operations.ts";
import * as pages from "./pages.ts";
import { STYLE } from "./style.ts";
import { readViewerToken } from "./viewer-token.ts";

// Admin pages: no scripts, styles only from this server, forms post only here, never framed.
const ADMIN_CSP =
    "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

export interface WebOptions {
    api: Api;
    /** The public origin, such as https://audit.example.com. https turns on secure cookies. */
    baseUrl: string;
    log?: (message: string) => void;
}

interface Visit {
    req: Request;
    url: URL;
    ip: string;
    cookies: Map<string, string>;
    setCookies: string[];
    csrfSeed: string;
    principal: Principal;
}

function parseCookies(header: string | null): Map<string, string> {
    const out = new Map<string, string>();
    for (const part of (header ?? "").split(";")) {
        const i = part.indexOf("=");
        if (i > 0) out.set(part.slice(0, i).trim(), part.slice(i + 1).trim());
    }
    return out;
}

const json = (status: number, data: unknown, headers: Record<string, string> = {}) =>
    new Response(JSON.stringify(data), {
        status,
        headers: { "content-type": "application/json; charset=utf-8", ...headers },
    });

const page = (status: number, body: string) =>
    new Response(body, { status, headers: { "content-type": "text/html; charset=utf-8" } });

const redirect = (to: string, status = 303) =>
    new Response(null, { status, headers: { location: to } });

const notAllowed = (allow: string) =>
    new Response("Method not allowed", { status: 405, headers: { allow } });

const errorOf = (r: CallResult) =>
    (r.data as { error?: string } | null)?.error ?? `error ${r.status}`;

/** A download, read from the database a few hundred rows at a time as it is sent. */
function fileResponse(f: FileOut): Response {
    const it = f.chunks[Symbol.iterator]();
    const encoder = new TextEncoder();
    const body = new ReadableStream<Uint8Array>({
        pull(c) {
            let text = "";
            for (;;) {
                const next = it.next();
                if (next.done) {
                    if (text) c.enqueue(encoder.encode(text));
                    c.close();
                    return;
                }
                text += next.value;
                if (text.length >= 64 * 1024) break;
            }
            c.enqueue(encoder.encode(text));
        },
    });
    return new Response(body, {
        headers: {
            "content-type": f.type,
            "content-disposition": `attachment; filename="${f.name.replace(/[^\w.-]/g, "_")}"`,
        },
    });
}

/** Thrown inside a page handler to answer with a message page. */
class PageError extends Error {
    readonly status: number;
    readonly title: string;

    constructor(status: number, title: string, message: string) {
        super(message);
        this.status = status;
        this.title = title;
    }
}

/**
 * Every route: the JSON API, the embeddable viewer, sign-in and the admin pages. Pages call the
 * same API operations as any other client, as the admin or viewer token behind the request.
 */
export class Web {
    private readonly api: Api;
    private readonly secure: boolean;
    private readonly origin: string;
    private readonly log: (message: string) => void;
    private readonly openapi: string;

    constructor(o: WebOptions) {
        this.api = o.api;
        this.origin = new URL(o.baseUrl).origin;
        this.secure = this.origin.startsWith("https:");
        this.log = o.log ?? (() => {});
        this.openapi = JSON.stringify(buildOpenApi(o.baseUrl), null, 2);
    }

    private get ctx() {
        return this.api.ctx;
    }

    /** `__Host-` cookies can't be set by subdomains or over plain HTTP. */
    private cookieName(base: string): string {
        return this.secure ? `__Host-${base}` : base;
    }

    private cookie(base: string, value: string, maxAgeSeconds: number): string {
        return `${this.cookieName(base)}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSeconds}${this.secure ? "; Secure" : ""}`;
    }

    async handle(req: Request, ip: string): Promise<Response> {
        let res: Response;
        const cookies = parseCookies(req.headers.get("cookie"));
        const seed = cookies.get(this.cookieName("ak_csrf"));
        const visit: Visit = {
            req,
            url: new URL(req.url),
            ip,
            cookies,
            setCookies: [],
            csrfSeed: seed && /^[\w-]{20,100}$/.test(seed) ? seed : "",
            principal: { kind: "anonymous" },
        };
        const adminId = this.ctx.auth.sessionAdmin(this.sessionToken(visit));
        const admin = adminId === null ? null : adminById(this.ctx, adminId);
        if (admin !== null)
            visit.principal = { kind: "admin", adminId: admin.id, email: admin.email };
        const viewer =
            visit.url.pathname === "/viewer" || visit.url.pathname.startsWith("/viewer/");
        try {
            res = await this.route(visit);
        } catch (err) {
            if (err instanceof PageError || err instanceof ApiError) {
                const title = err instanceof PageError ? err.title : "That didn't work";
                res = page(
                    err.status,
                    pages.messagePage(title, err.message, viewer ? null : this.chrome(visit)),
                );
                if (err instanceof ApiError && err.retryAfter !== null)
                    res.headers.set("retry-after", String(err.retryAfter));
            } else {
                this.log(
                    `request failed: ${err instanceof Error ? (err.stack ?? err.message) : String(err)}`,
                );
                res = new Response("Something went wrong.", {
                    status: 500,
                    headers: { "content-type": "text/plain" },
                });
            }
        }
        if (viewer) {
            // The viewer is meant to be framed by your app, and only by the origins you list.
            const ancestors = this.ctx.settings.frameAncestors;
            res.headers.set(
                "content-security-policy",
                `default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors ${ancestors.length > 0 ? ancestors.join(" ") : "'none'"}`,
            );
            // The token is in the address: never send it on to another site.
            res.headers.set("referrer-policy", "no-referrer");
        } else {
            res.headers.set("content-security-policy", ADMIN_CSP);
            res.headers.set("referrer-policy", "same-origin");
            res.headers.set("x-frame-options", "DENY");
        }
        res.headers.set("x-content-type-options", "nosniff");
        res.headers.set("cross-origin-opener-policy", "same-origin");
        if (this.secure) res.headers.set("strict-transport-security", "max-age=31536000");
        if (!res.headers.has("cache-control")) res.headers.set("cache-control", "no-store");
        for (const c of visit.setCookies) res.headers.append("set-cookie", c);
        return res;
    }

    private async route(v: Visit): Promise<Response> {
        const path = v.url.pathname;
        const method = v.req.method === "HEAD" ? "GET" : v.req.method;
        if (path === "/healthz") {
            try {
                this.ctx.db.get("SELECT 1");
                return json(200, { status: "ok" });
            } catch {
                return json(503, { status: "unavailable" });
            }
        }
        if (path === "/static/style.css")
            return new Response(STYLE, {
                headers: {
                    "content-type": "text/css; charset=utf-8",
                    "cache-control": "public, max-age=3600",
                },
            });
        if (path === "/openapi.json")
            return new Response(this.openapi, {
                headers: { "content-type": "application/json; charset=utf-8" },
            });
        if (path.startsWith("/api/")) return this.apiRequest(v, method, path);
        let segments: string[];
        try {
            segments = path.split("/").filter(Boolean).map(decodeURIComponent);
        } catch {
            throw new PageError(400, "Bad request", "That address is malformed.");
        }
        const [first, ...rest] = segments;
        if (first === "viewer") {
            if (method !== "GET") return notAllowed("GET");
            return this.viewer(v, rest);
        }
        if (first === "login" && rest.length === 0) return this.login(v, method);
        if (first === "logout" && rest.length === 0)
            return method === "POST" ? this.logout(v) : notAllowed("POST");
        if (first === "admin") return this.admin(v, method, rest);
        if (segments.length === 0) return method === "GET" ? redirect("/admin") : notAllowed("GET");
        throw new PageError(404, "Not found", "There is no such page.");
    }

    // --- callers and CSRF ---------------------------------------------------------------------

    private sessionToken = (v: Visit) => v.cookies.get(this.cookieName("ak_session"));

    private csrfData(v: Visit): string {
        return `${v.csrfSeed}\u0000${this.sessionToken(v) ?? ""}`;
    }

    /** A token for this browser's forms, bound to its CSRF cookie and its session. */
    private csrf(v: Visit): string {
        if (v.csrfSeed === "") {
            v.csrfSeed = newSecret(24);
            v.setCookies.push(this.cookie("ak_csrf", v.csrfSeed, 400 * 86_400));
        }
        return this.ctx.auth.sign("csrf", this.csrfData(v));
    }

    private csrfValid(v: Visit, token: string | null): boolean {
        return (
            v.csrfSeed !== "" &&
            token !== null &&
            this.ctx.auth.checkSigned("csrf", this.csrfData(v), token)
        );
    }

    /** Browsers say where a form or request came from; anything from another site is refused. */
    private sameOrigin(v: Visit): boolean {
        const origin = v.req.headers.get("origin");
        return origin === null || origin === this.origin;
    }

    private chrome(v: Visit): pages.Chrome {
        return {
            csrf: this.csrf(v),
            email: v.principal.kind === "admin" ? v.principal.email : null,
            path: v.url.pathname + v.url.search,
        };
    }

    private call(v: Visit, op: string, params: P): Promise<CallResult> {
        return this.api.call(v.principal, v.ip, op, params, true);
    }

    /** Calls an operation for a page; anything but success becomes the error page. */
    private async need<T>(v: Visit, op: string, params: P = {}): Promise<T> {
        const r = await this.call(v, op, params);
        if (r.status >= 400)
            throw new PageError(
                r.status,
                r.status === 404 ? "Not found" : "That didn't work",
                errorOf(r),
            );
        return r.data as T;
    }

    /** A form from one of this site's pages: same origin and a valid CSRF token, or null. */
    private async trustedForm(v: Visit): Promise<URLSearchParams | null> {
        if (
            !(v.req.headers.get("content-type") ?? "").startsWith(
                "application/x-www-form-urlencoded",
            )
        )
            return null;
        const form = new URLSearchParams(await v.req.text());
        if (!this.sameOrigin(v) || !this.csrfValid(v, form.get("_csrf"))) return null;
        return form;
    }

    private expired(): never {
        throw new PageError(403, "Form expired", "Reload the page and try again.");
    }

    // --- the JSON API -------------------------------------------------------------------------

    private async apiRequest(v: Visit, method: string, path: string): Promise<Response> {
        const found = this.api.match(method, path);
        if (found === null) return json(404, { error: "no such API route" });
        if (found === "method") return json(405, { error: "method not allowed" });
        const { op, params } = found;
        const raw: P = { ...params };
        let principal = v.principal;
        const auth = v.req.headers.get("authorization");
        if (auth !== null) {
            const key = auth.startsWith("Bearer ")
                ? this.ctx.auth.findKey(auth.slice(7).trim())
                : null;
            if (key === null)
                return json(401, { error: "invalid API key" }, { "www-authenticate": "Bearer" });
            principal = {
                kind: "key",
                keyId: key.id,
                tenant: key.tenant,
                scopes: key.scopes.split(" "),
            };
        }
        if (isChange(op)) {
            if (!this.sameOrigin(v))
                return json(403, { error: "cross-origin requests are not accepted" });
            // Browser sessions need the page's CSRF token; API keys are never sent by browsers.
            if (principal.kind === "admin" && !this.csrfValid(v, v.req.headers.get("x-csrf-token")))
                return json(403, { error: "missing or wrong x-csrf-token header" });
            const body = await v.req.text();
            if (body.trim() !== "") {
                // A form on another site can't send JSON without asking first, and we never say yes.
                if (!(v.req.headers.get("content-type") ?? "").startsWith("application/json"))
                    return json(415, { error: "send JSON with content-type application/json" });
                let parsed: unknown;
                try {
                    parsed = JSON.parse(body);
                } catch {
                    return json(400, { error: "the body is not valid JSON" });
                }
                if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed))
                    return json(400, { error: "the body must be a JSON object" });
                for (const [k, val] of Object.entries(parsed)) {
                    if (k === "__proto__")
                        return json(400, { error: "unknown parameter __proto__" });
                    if (Object.hasOwn(params, k))
                        return json(400, { error: `${k} is part of the path` });
                    raw[k] = val;
                }
            }
            for (const [k, val] of v.url.searchParams) {
                if (k !== "dryRun") return json(400, { error: `unknown query parameter ${k}` });
                raw.dryRun = val === "true";
            }
        } else {
            for (const [k, val] of v.url.searchParams) {
                if (k === "__proto__" || Object.hasOwn(params, k))
                    return json(400, { error: `unknown query parameter ${k}` });
                raw[k] = val;
            }
        }
        const r = await this.api.call(principal, v.ip, op.name, raw);
        if (r.file) return fileResponse(r.file);
        return json(r.status, r.data, r.retryAfter ? { "retry-after": String(r.retryAfter) } : {});
    }

    // --- the embeddable viewer ----------------------------------------------------------------

    private async viewer(v: Visit, rest: string[]): Promise<Response> {
        this.ctx.limiter.take("viewer", ipKey(v.ip));
        const secret = this.ctx.settings.viewerSecret;
        if (secret === null)
            throw new PageError(
                503,
                "Viewer is off",
                "This server has no viewer secret configured.",
            );
        const token = v.url.searchParams.get("token") ?? "";
        const claims = readViewerToken(secret, token, this.ctx.now());
        if ("error" in claims)
            throw new PageError(401, "Can't open the audit log", `${claims.error}.`);
        const tenant = this.ctx.db.get<{ id: string; name: string }>(
            "SELECT id, name FROM tenants WHERE id = $id",
            {
                id: claims.tenant,
            },
        );
        if (tenant === undefined)
            throw new PageError(404, "Not found", "This audit log does not exist.");
        v.principal = { kind: "viewer", tenant: tenant.id, scopes: claims.scopes, sub: claims.sub };
        const query: P = { tenant: tenant.id };
        for (const k of ["actor", "action", "target", "from", "to", "metadata", "before"]) {
            const value = v.url.searchParams.get(k);
            if (value !== null && value !== "") query[k] = value;
        }
        const view: pages.ViewerChrome = {
            tenant: tenant.name,
            token,
            canExport: claims.scopes.includes("export"),
            expiresAt: new Date(claims.exp * 1000).toISOString(),
        };
        const [what, id, ...more] = rest;
        if (what === undefined) {
            const r = await this.call(v, "searchEvents", query);
            if (r.status === 400) return page(400, pages.viewerPage(view, query, null, errorOf(r)));
            if (r.status >= 400) throw new PageError(r.status, "That didn't work", errorOf(r));
            return page(200, pages.viewerPage(view, query, r.data as pages.EventPage, null));
        }
        if (what === "events" && id !== undefined && more.length === 0) {
            const data = await this.need<{ event: pages.EventJson }>(v, "getEvent", {
                tenant: tenant.id,
                event: id,
            });
            return page(200, pages.eventPage(view, data.event));
        }
        if ((what === "export" || what === "bundle") && id === undefined) {
            if (what === "export") {
                delete query.before;
                const format = v.url.searchParams.get("format");
                if (format !== null) query.format = format;
            }
            const r = await this.call(
                v,
                what === "export" ? "exportEvents" : "exportBundle",
                what === "export" ? query : { tenant: tenant.id },
            );
            if (!r.file) throw new PageError(r.status, "That didn't work", errorOf(r));
            return fileResponse(r.file);
        }
        throw new PageError(404, "Not found", "There is no such page.");
    }

    // --- signing in ---------------------------------------------------------------------------

    private async login(v: Visit, method: string): Promise<Response> {
        const next = localPath(v.url.searchParams.get("next"), "/admin");
        if (method === "GET") return page(200, pages.loginPage(this.chrome(v), next, null));
        if (method !== "POST") return notAllowed("GET, POST");
        const form = await this.trustedForm(v);
        if (form === null) this.expired();
        try {
            const admin = signIn(
                this.ctx,
                v.ip,
                form.get("email") ?? "",
                form.get("password") ?? "",
                form.get("code") ?? "",
            );
            this.ctx.auth.endSession(this.sessionToken(v));
            const token = this.ctx.auth.createSession(admin.id);
            v.cookies.set(this.cookieName("ak_session"), token);
            v.setCookies.push(this.cookie("ak_session", token, 12 * 3600));
            v.principal = { kind: "admin", adminId: admin.id, email: admin.email };
        } catch (err) {
            if (!(err instanceof ApiError)) throw err;
            const res = page(err.status, pages.loginPage(this.chrome(v), next, err.message));
            if (err.retryAfter !== null) res.headers.set("retry-after", String(err.retryAfter));
            return res;
        }
        return redirect(localPath(form.get("next"), "/admin"));
    }

    private async logout(v: Visit): Promise<Response> {
        if ((await this.trustedForm(v)) === null) this.expired();
        this.ctx.auth.endSession(this.sessionToken(v));
        v.setCookies.push(this.cookie("ak_session", "", 0));
        return redirect("/login");
    }

    // --- admin pages --------------------------------------------------------------------------

    private async admin(v: Visit, method: string, rest: string[]): Promise<Response> {
        if (v.principal.kind !== "admin") {
            if (method !== "GET") this.expired();
            return redirect(`/login?next=${encodeURIComponent(v.url.pathname)}`);
        }
        const c = this.chrome(v);
        const [a, b, d, ...more] = rest;
        if (a === "do" && b !== undefined && rest.length === 2) {
            if (method !== "POST") return notAllowed("POST");
            return this.adminAction(v, b);
        }
        if (method !== "GET") return notAllowed("GET");
        if (a === undefined) {
            const [tenants, keys] = await Promise.all([
                this.need<pages.TenantList>(v, "listTenants"),
                this.need<pages.KeyList>(v, "listKeys"),
            ]);
            return page(
                200,
                pages.homePage(
                    c,
                    tenants,
                    keys.keys.filter((k) => k.tenant === null),
                ),
            );
        }
        if (a === "tenants" && b !== undefined && d === undefined) {
            const t = { tenant: b };
            const [tenant, keys, streams, checkpoints] = await Promise.all([
                this.need<pages.TenantResult>(v, "getTenant", t),
                this.need<pages.KeyList>(v, "listKeys", t),
                this.need<pages.StreamList>(v, "listStreams", t),
                this.need<pages.CheckpointList>(v, "listCheckpoints", t),
            ]);
            return page(
                200,
                pages.tenantPage(
                    c,
                    tenant.tenant,
                    keys.keys,
                    streams.streams,
                    checkpoints.checkpoints,
                ),
            );
        }
        if (a === "tenants" && b !== undefined && d === "viewer" && more.length === 0) {
            const minted = await this.need<{ url: string }>(v, "createViewerToken", {
                tenant: b,
                export: "true",
                subject: `admin:${v.principal.email}`,
            });
            return redirect(new URL(minted.url).pathname + new URL(minted.url).search);
        }
        if (a === "tenants" && b !== undefined && d === "streams" && more.length === 1) {
            const s = { tenant: b, stream: more[0] };
            const [stream, dead] = await Promise.all([
                this.need<pages.StreamResult>(v, "getStream", s),
                this.need<pages.DeadLetterList>(v, "listDeadLetters", s),
            ]);
            return page(200, pages.streamPage(c, stream.stream, dead.deadLetters));
        }
        if (a === "schemas" && b === undefined)
            return page(200, pages.schemasPage(c, await this.need(v, "listSchemas")));
        if (a === "activity" && b === undefined) {
            const before = v.url.searchParams.get("before");
            return page(
                200,
                pages.activityPage(c, await this.need(v, "listActivity", before ? { before } : {})),
            );
        }
        throw new PageError(404, "Not found", "There is no such page.");
    }

    /**
     * Every admin form posts to /admin/do/<operation> with its parameters, and comes back to the
     * page in `back`. A new key's secret is shown once instead.
     */
    private async adminAction(v: Visit, op: string): Promise<Response> {
        const form = await this.trustedForm(v);
        if (form === null) this.expired();
        const back = localPath(form.get("back"), "/admin");
        const params: P = {};
        for (const [k, val] of form) {
            if (k === "_csrf" || k === "back") continue;
            params[k] = k in params ? `${params[k]} ${val}` : val;
        }
        const r = await this.call(v, op, params);
        if (r.status >= 400) throw new PageError(r.status, "That didn't work", errorOf(r));
        if (op === "createKey") {
            const created = r.data as { key: pages.KeyJson; secret: string };
            return page(
                201,
                pages.secretPage(
                    this.chrome(v),
                    "New API key",
                    created.key.label,
                    created.secret,
                    back,
                ),
            );
        }
        return redirect(op === "deleteTenant" ? "/admin" : back);
    }
}
