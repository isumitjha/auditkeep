import { describe, expect, it } from "vitest";
import { csvCell } from "../src/text.ts";
import { mintViewerToken } from "../src/viewer-token.ts";
import {
    type Answer,
    BASE,
    HOOK_SECRET,
    totpNow,
    VIEWER_SECRET,
    type World,
    world,
} from "./helpers.ts";

const XSS = `<script>alert(1)</script><img src=x onerror=alert(2)>"'`;

/** A browser with a cookie jar, talking to the handler directly. */
class Browser {
    readonly cookies = new Map<string, string>();
    readonly w: World;
    lastHtml = "";

    constructor(w: World) {
        this.w = w;
    }

    async request(path: string, init: RequestInit = {}): Promise<Response> {
        const headers = new Headers(init.headers);
        if (this.cookies.size > 0)
            headers.set("cookie", [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; "));
        const res = await this.w.app.web.handle(
            new Request(`${BASE}${path}`, { ...init, headers }),
            "198.51.100.7",
        );
        for (const c of res.headers.getSetCookie()) {
            const [name, value] = (c.split(";")[0] as string).split("=") as [string, string];
            if (/Max-Age=0/.test(c)) this.cookies.delete(name);
            else this.cookies.set(name, value);
        }
        if ((res.headers.get("content-type") ?? "").startsWith("text/html"))
            this.lastHtml = await res.clone().text();
        return res;
    }

    csrf(): string {
        const m = /name="_csrf" value="([^"]+)"/.exec(this.lastHtml);
        if (!m) throw new Error("no CSRF token on the last page");
        return m[1] as string;
    }

    post(path: string, form: Record<string, string>, headers: Record<string, string> = {}) {
        return this.request(path, {
            method: "POST",
            headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
            body: new URLSearchParams(form).toString(),
        });
    }
}

async function signedIn(w: World) {
    const created = await w.ok("createAdmin", { email: "admin@example.com" });
    const b = new Browser(w);
    await b.request("/login");
    const res = await b.post("/login", {
        _csrf: b.csrf(),
        email: "admin@example.com",
        password: created.credentials.password,
        code: totpNow(created.credentials.totpSecret, w.now.ms),
    });
    expect(res.status).toBe(303);
    w.now.ms += 30_000;
    await b.request("/admin");
    return { b, created };
}

describe("the viewer page", () => {
    it("escapes every value an event carries, and runs no scripts", async () => {
        const w = world({ settings: { frameAncestors: ["https://app.example.com"] } });
        await w.ok("createTenant", { id: "acme", name: XSS });
        await w.record("acme", [
            {
                action: "user.signed_in",
                actor: { id: XSS, name: XSS, type: XSS },
                target: { id: XSS, name: XSS },
                context: { ip: "203.0.113.5", user_agent: XSS },
                metadata: { note: XSS, [XSS]: XSS },
            },
        ]);
        const id = (await w.ok("searchEvents", { tenant: "acme" })).events[0].id;
        const token = mintViewerToken(
            VIEWER_SECRET,
            { tenant: "acme", ttlSeconds: 600, scopes: ["view", "export"] },
            w.now.ms,
        ).token;
        for (const path of [
            `/viewer?token=${token}&actor=${encodeURIComponent(XSS)}`,
            `/viewer?token=${token}`,
            `/viewer/events/${id}?token=${token}`,
        ]) {
            const res = await w.http("GET", path);
            const body = await res.text();
            expect(body).not.toContain("<script>");
            expect(body).not.toContain("<img");
            // Every onerror in the page is escaped text or URL-encoded in a link, never a tag's own.
            const safe = body
                .replaceAll("&lt;img src=x onerror", "")
                .replaceAll("%3Cimg+src%3Dx+onerror", "");
            expect(safe).not.toContain("onerror");
            const csp = res.headers.get("content-security-policy") ?? "";
            expect(csp).toContain("default-src 'none'");
            expect(csp).not.toContain("script-src");
            expect(csp).toContain("frame-ancestors https://app.example.com");
            expect(res.headers.get("x-frame-options")).toBeNull();
            expect(res.headers.get("referrer-policy")).toBe("no-referrer");
        }
        const event = await (await w.http("GET", `/viewer/events/${id}?token=${token}`)).text();
        expect(event).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    });

    it("can't be framed by anyone when no frame ancestors are set, and admin pages never can", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        const token = mintViewerToken(
            VIEWER_SECRET,
            { tenant: "acme", ttlSeconds: 600 },
            w.now.ms,
        ).token;
        const viewer = await w.http("GET", `/viewer?token=${token}`);
        expect(viewer.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
        const login = await w.http("GET", "/login");
        expect(login.headers.get("x-frame-options")).toBe("DENY");
        expect(login.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    });

    it("shows search errors on the page instead of failing", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        const token = mintViewerToken(
            VIEWER_SECRET,
            { tenant: "acme", ttlSeconds: 600 },
            w.now.ms,
        ).token;
        const res = await w.http("GET", `/viewer?token=${token}&from=tomorrow`);
        expect(res.status).toBe(400);
        expect(await res.text()).toContain("from must be a date");
    });
});

describe("CSV exports", () => {
    it("neutralise cells a spreadsheet would run as a formula", async () => {
        for (const [input, out] of [
            ['=HYPERLINK("http://x")', `"'=HYPERLINK(""http://x"")"`],
            ["+1+2", "'+1+2"],
            ["-2+3", "'-2+3"],
            ["@SUM(A1)", "'@SUM(A1)"],
            ["\t=1", "'\t=1"],
            [" =1", "' =1"],
            ["plain, text", '"plain, text"'],
            ["safe", "safe"],
        ] as const)
            expect(csvCell(input), input).toBe(out);
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        await w.record("acme", [
            { action: "user.renamed", actor: { id: "u1", name: "=cmd|' /C calc'!A0" } },
        ]);
        const r = await w.app.api.call({ kind: "operator" }, "local", "exportEvents", {
            tenant: "acme",
        });
        const csv = [...(r.file?.chunks ?? [])].join("");
        expect(csv.split("\r\n")[0]).toBe(
            "id,seq,occurred_at,received_at,action,actor_id,actor_type,actor_name,target_id,target_type,target_name,ip,user_agent,metadata,hash",
        );
        expect(csv).toContain(",'=cmd|' /C calc'!A0,");
        expect(r.file?.name).toBe("auditkeep-acme-2026-06-01.csv");
    });
});

describe("admin sign-in and pages", () => {
    it("needs the password and a fresh TOTP code, once", async () => {
        const w = world();
        const created = await w.ok("createAdmin", { email: "admin@example.com" });
        const b = new Browser(w);
        await b.request("/login");
        const code = totpNow(created.credentials.totpSecret, w.now.ms);
        const wrong = await b.post("/login", {
            _csrf: b.csrf(),
            email: "admin@example.com",
            password: "nope",
            code,
        });
        expect(wrong.status).toBe(401);
        const noCsrf = await b.post("/login", {
            email: "admin@example.com",
            password: created.credentials.password,
            code,
        });
        expect(noCsrf.status).toBe(403);
        await b.request("/login");
        const ok = await b.post("/login", {
            _csrf: b.csrf(),
            email: "admin@example.com",
            password: created.credentials.password,
            code,
        });
        expect(ok.status).toBe(303);
        const again = new Browser(w);
        await again.request("/login");
        const replay = await again.post("/login", {
            _csrf: again.csrf(),
            email: "admin@example.com",
            password: created.credentials.password,
            code,
        });
        expect(replay.status).toBe(401);
        expect(
            (await w.ok("listActivity")).activity.some(
                (a: { action: string }) => a.action === "signin.failed",
            ),
        ).toBe(true);
    });

    it("rate-limits sign-in attempts", async () => {
        const w = world();
        await w.ok("createAdmin", { email: "admin@example.com" });
        const b = new Browser(w);
        await b.request("/login");
        let last = 0;
        for (let i = 0; i < 6; i++)
            last = (
                await b.post("/login", {
                    _csrf: b.csrf(),
                    email: "admin@example.com",
                    password: "x",
                    code: "000000",
                })
            ).status;
        expect(last).toBe(429);
    });

    it("limits wrong codes after a right password per account, from any number of addresses", async () => {
        const { signIn } = await import("../src/core/admins.ts");
        const w = world();
        const created = await w.ok("createAdmin", { email: "admin@example.com" });
        const { password, totpSecret } = created.credentials;
        const attempt = (ip: string, pw: string, code: string) => {
            try {
                signIn(w.app.ctx, ip, "admin@example.com", pw, code);
                return 200;
            } catch (err) {
                return (err as { status: number }).status;
            }
        };
        const wrongCode = totpNow(totpSecret, w.now.ms) === "000000" ? "111111" : "000000";
        // Strangers without the password can't lock the account: their failures don't count.
        for (let i = 0; i < 30; i++)
            expect(attempt(`198.51.100.${i}`, "wrong", wrongCode)).toBe(401);
        // Someone with the password guessing codes from a new address each time is stopped.
        for (let i = 0; i < 10; i++)
            expect(attempt(`203.0.113.${i}`, password, wrongCode)).toBe(401);
        expect(attempt("203.0.113.200", password, wrongCode)).toBe(429);
        expect(attempt("203.0.113.201", password, totpNow(totpSecret, w.now.ms))).toBe(429);
        w.now.ms += 15 * 60_000;
        expect(attempt("203.0.113.202", password, totpNow(totpSecret, w.now.ms))).toBe(200);
    });

    it("retries every dead letter of a stream from its page", async () => {
        const w = world();
        const { b } = await signedIn(w);
        await w.ok("createTenant", { id: "acme" });
        const { stream } = await w.ok("createStream", {
            tenant: "acme",
            name: "hook",
            type: "webhook",
            config: { secret: HOOK_SECRET, url: "https://hooks.example.com/audit" },
        });
        const page = `/admin/tenants/acme/streams/${stream.id}`;
        await b.request(page);
        expect(b.lastHtml).not.toContain("/admin/do/retryAllDeadLetters");
        for (const seq of [1, 2])
            w.app.db.run(
                "INSERT INTO dead_letters (stream_id, from_seq, to_seq, error, status, created_at, updated_at) VALUES ($s, $seq, $seq, 'down', 'dead', 0, 0)",
                { s: stream.id, seq },
            );
        await b.request(page);
        expect(b.lastHtml).toContain('action="/admin/do/retryAllDeadLetters"');
        const res = await b.post("/admin/do/retryAllDeadLetters", {
            _csrf: b.csrf(),
            back: page,
            tenant: "acme",
            stream: String(stream.id),
        });
        expect(res.status).toBe(303);
        const dead = (await w.ok("listDeadLetters", { tenant: "acme", stream: stream.id }))
            .deadLetters;
        expect(dead.map((d: { status: string }) => d.status)).toEqual(["retrying", "retrying"]);
    });

    it("manages tenants and keys through forms, showing a new key's secret once", async () => {
        const w = world();
        const { b } = await signedIn(w);
        expect((await b.request("/admin")).status).toBe(200);
        const create = await b.post("/admin/do/createTenant", {
            _csrf: b.csrf(),
            back: "/admin",
            id: "acme",
            name: XSS,
        });
        expect(create.status).toBe(303);
        const tenant = await b.request("/admin/tenants/acme");
        expect(tenant.status).toBe(200);
        expect(b.lastHtml).not.toContain("<script>");
        const key = await b.request("/admin/do/createKey", {
            method: "POST",
            headers: { "content-type": "application/x-www-form-urlencoded" },
            body: `_csrf=${encodeURIComponent(b.csrf())}&back=%2Fadmin%2Ftenants%2Facme&tenant=acme&label=backend&scopes=events%3Awrite&scopes=events%3Aread`,
        });
        expect(key.status).toBe(201);
        const secret = /<pre class="secret">(ak_[\w-]+)<\/pre>/.exec(b.lastHtml)?.[1] as string;
        expect(secret).toBeDefined();
        const listed = (await w.ok("listKeys", { tenant: "acme" })).keys[0];
        expect(listed.scopes).toEqual(["events:write", "events:read"]);
        await b.request("/admin/tenants/acme");
        expect(b.lastHtml).not.toContain(secret);
        // Opening the audit log mints a short-lived viewer link.
        const open = await b.request("/admin/tenants/acme/viewer");
        expect(open.status).toBe(303);
        expect(open.headers.get("location")).toMatch(/^\/viewer\?token=akv1\./);
        // Forms without the CSRF token, or from another origin, are refused.
        expect(
            (await b.post("/admin/do/deleteTenant", { tenant: "acme", confirm: "acme" })).status,
        ).toBe(403);
        expect(
            (
                await b.post(
                    "/admin/do/deleteTenant",
                    { _csrf: b.csrf(), tenant: "acme", confirm: "acme" },
                    { origin: "https://evil.example" },
                )
            ).status,
        ).toBe(403);
        expect((await w.ok("listTenants")).tenants).toHaveLength(1);
        for (const page of ["/admin/schemas", "/admin/activity"])
            expect((await b.request(page)).status).toBe(200);
    });

    it("needs the CSRF header for API changes made with a session", async () => {
        const w = world();
        const { b } = await signedIn(w);
        const body = JSON.stringify({ id: "acme" });
        const headers = { "content-type": "application/json" };
        expect((await b.request("/api/v1/tenants", { method: "POST", headers, body })).status).toBe(
            403,
        );
        const ok = await b.request("/api/v1/tenants", {
            method: "POST",
            headers: { ...headers, "x-csrf-token": b.csrf() },
            body,
        });
        expect(ok.status).toBe(201);
        // Without signing in, nothing.
        expect((await w.http("GET", "/admin")).status).toBe(303);
        expect((await w.http("GET", "/api/v1/tenants")).status).toBe(401);
    });

    it("refuses bodies that aren't JSON objects and parameters it doesn't know", async () => {
        const w = world();
        await w.ok("createTenant", { id: "acme" });
        const k = await w.key("acme", "events:write");
        const raw = (body: string, type = "application/json") =>
            w.app.web.handle(
                new Request(`${BASE}/api/v1/tenants/acme/events`, {
                    method: "POST",
                    headers: { authorization: `Bearer ${k.secret}`, "content-type": type },
                    body,
                }),
                "198.51.100.7",
            );
        expect((await raw("[]")).status).toBe(400);
        expect((await raw("{")).status).toBe(400);
        expect((await raw('{"events":[],"surprise":1}')).status).toBe(400);
        expect((await raw('{"tenant":"globex","events":[]}')).status).toBe(400);
        expect((await raw('{"events":[]}', "text/plain")).status).toBe(415);
        expect((await w.http("GET", "/healthz")).status).toBe(200);
        const spec = (await (await w.http("GET", "/openapi.json")).json()) as Answer;
        expect(spec.servers[0].url).toBe(BASE);
    });
});
