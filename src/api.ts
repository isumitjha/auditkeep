import { createAdmin, resetAdmin } from "./core/admins.ts";
import {
    applyRetention,
    bundleLines,
    createCheckpoint,
    getPublicKey,
    listCheckpoints,
    verifyTenant,
} from "./core/chain.ts";
import {
    activity,
    actor,
    type Ctx,
    isAdmin,
    type P,
    type Principal,
    unauthorized,
} from "./core/context.ts";
import {
    CSV_COLUMNS,
    csvCells,
    exportRows,
    filtersOf,
    getEvent,
    recordEvents,
    searchEvents,
} from "./core/events.ts";
import { deleteSchema, listSchemas, putSchema } from "./core/schemas.ts";
import {
    createStream,
    deleteStream,
    getStream,
    listDeadLetters,
    listStreams,
    retryAllDeadLetters,
    retryDeadLetter,
    updateStream,
} from "./core/streams.ts";
import {
    createKey,
    createTenant,
    deleteTenant,
    getTenant,
    listActivity,
    listKeys,
    listTenants,
    requireTenant,
    revokeKey,
    updateTenant,
} from "./core/tenants.ts";
import { ApiError, badRequest, forbidden, notFound } from "./errors.ts";
import { BY_NAME, isChange, type Operation, type OpName, type Param } from "./operations.ts";
import { csvRow } from "./text.ts";
import { VERSION } from "./version.ts";
import { MAX_VIEWER_TTL_SECONDS, mintViewerToken } from "./viewer-token.ts";

export interface FileOut {
    name: string;
    type: string;
    chunks: Iterable<string>;
}

export interface CallResult {
    status: number;
    data: unknown;
    retryAfter?: number;
    file?: FileOut;
}

type Handler = (ctx: Ctx, who: Principal, p: P) => unknown;

const viewerToken: Handler = (ctx, who, p) => {
    const secret = ctx.settings.viewerSecret;
    if (secret === null)
        throw new ApiError(503, "the viewer is off: set AUDITKEEP_VIEWER_SECRET to turn it on");
    const tenant = requireTenant(ctx, String(p.tenant)).id;
    const minted = mintViewerToken(
        secret,
        {
            tenant,
            ttlSeconds: Math.min(
                (p.ttlSeconds as number | undefined) ?? 900,
                MAX_VIEWER_TTL_SECONDS,
            ),
            scopes: p.export === true ? ["view", "export"] : ["view"],
            ...(p.subject === undefined ? {} : { sub: String(p.subject) }),
        },
        ctx.now(),
    );
    activity(ctx, actor(who), "viewer.token", tenant, {
        export: p.export === true,
        subject: p.subject ?? null,
    });
    return {
        token: minted.token,
        expiresAt: new Date(minted.expiresAt).toISOString(),
        url: `${ctx.baseUrl}/viewer?token=${encodeURIComponent(minted.token)}`,
    };
};

const HANDLERS: Record<Exclude<OpName, "health" | "exportEvents" | "exportBundle">, Handler> = {
    getPublicKey: (ctx) => getPublicKey(ctx),
    recordEvents: (ctx, _who, p) => recordEvents(ctx, p),
    searchEvents: (ctx, _who, p) => searchEvents(ctx, p),
    getEvent: (ctx, _who, p) => getEvent(ctx, p),
    verifyTenant: (ctx, _who, p) => verifyTenant(ctx, p),
    listCheckpoints: (ctx, _who, p) => listCheckpoints(ctx, p),
    createCheckpoint,
    createViewerToken: viewerToken,
    listStreams: (ctx, _who, p) => listStreams(ctx, p),
    createStream,
    getStream: (ctx, _who, p) => getStream(ctx, p),
    updateStream,
    deleteStream,
    listDeadLetters: (ctx, _who, p) => listDeadLetters(ctx, p),
    retryDeadLetter,
    retryAllDeadLetters,
    listTenants: (ctx) => listTenants(ctx),
    createTenant,
    getTenant: (ctx, _who, p) => getTenant(ctx, p),
    updateTenant,
    deleteTenant,
    applyRetention: (ctx, who) => applyRetention(ctx, who),
    listKeys: (ctx, _who, p) => listKeys(ctx, p),
    createKey,
    revokeKey,
    listSchemas: (ctx) => listSchemas(ctx),
    putSchema,
    deleteSchema,
    listActivity: (ctx, _who, p) => listActivity(ctx, p),
    createAdmin,
    resetAdmin,
};

function exportFile(ctx: Ctx, op: Operation, p: P): FileOut {
    const tenant = requireTenant(ctx, String(p.tenant)).id;
    const day = new Date(ctx.now()).toISOString().slice(0, 10);
    if (op.name === "exportBundle")
        return {
            name: `auditkeep-${tenant}-bundle-${day}.jsonl`,
            type: "application/x-ndjson",
            chunks: bundleLines(ctx, tenant),
        };
    const filters = filtersOf(p);
    if (p.format === "jsonl")
        return {
            name: `auditkeep-${tenant}-${day}.jsonl`,
            type: "application/x-ndjson",
            chunks: (function* () {
                for (const e of exportRows(ctx, tenant, filters)) yield `${JSON.stringify(e)}\n`;
            })(),
        };
    return {
        name: `auditkeep-${tenant}-${day}.csv`,
        type: "text/csv; charset=utf-8",
        chunks: (function* () {
            yield csvRow(CSV_COLUMNS);
            for (const e of exportRows(ctx, tenant, filters)) yield csvRow(csvCells(e));
        })(),
    };
}

const TRUE = new Set(["true", "1", "on", "yes"]);
const FALSE = new Set(["false", "0", "off", "no"]);

/** Checks one value against its declared type. `loose` accepts the strings URLs and forms carry. */
function coerce(param: Param, value: unknown, loose: boolean): unknown {
    const fail = (what: string) => badRequest(`${param.name} must be ${what}`);
    switch (param.type) {
        case "string": {
            if (typeof value !== "string") throw fail("a string");
            if (param.max !== undefined && value.length > param.max)
                throw fail(`at most ${param.max} characters`);
            if (param.enum && !param.enum.includes(value))
                throw fail(`one of ${param.enum.join(", ")}`);
            return value;
        }
        case "integer": {
            const n =
                loose && typeof value === "string" && /^-?\d{1,16}$/.test(value.trim())
                    ? Number(value)
                    : value;
            if (typeof n !== "number" || !Number.isSafeInteger(n)) throw fail("a whole number");
            if (param.min !== undefined && n < param.min) throw fail(`at least ${param.min}`);
            if (param.max !== undefined && n > param.max) throw fail(`at most ${param.max}`);
            return n;
        }
        case "boolean": {
            if (typeof value === "boolean") return value;
            if (loose && typeof value === "string" && TRUE.has(value)) return true;
            if (loose && typeof value === "string" && FALSE.has(value)) return false;
            throw fail("true or false");
        }
        case "json": {
            if (!loose || typeof value !== "string") return value;
            try {
                return JSON.parse(value);
            } catch {
                throw fail("JSON");
            }
        }
    }
}

const DRY_RUN: Param = {
    name: "dryRun",
    in: "body",
    type: "boolean",
    required: false,
    description: "",
};

/** Validates a call's parameters against the operation's table entry. Unknown names are errors. */
export function validate(
    op: Operation,
    raw: P,
    fromStrings: boolean,
): { params: P; dryRun: boolean } {
    const known = new Map(op.params.map((p) => [p.name, p]));
    if (isChange(op)) known.set("dryRun", DRY_RUN);
    for (const key of Object.keys(raw)) {
        if (!known.has(key)) throw badRequest(`unknown parameter ${key}`);
    }
    const params: P = {};
    for (const param of known.values()) {
        let value = Object.hasOwn(raw, param.name) ? raw[param.name] : undefined;
        const loose = fromStrings || param.in !== "body";
        if (value === null || (loose && value === "")) value = undefined;
        if (value === undefined) {
            if (param.required) throw badRequest(`${param.name} is required`);
            continue;
        }
        params[param.name] = coerce(param, value, loose);
    }
    const dryRun = params.dryRun === true;
    delete params.dryRun;
    return { params, dryRun };
}

interface Route {
    op: Operation;
    pattern: RegExp;
    names: string[];
}

/** The JSON API: every operation, with its access rules, dry runs and activity log. */
export class Api {
    readonly ctx: Ctx;
    private readonly routes: Route[];

    constructor(ctx: Ctx) {
        this.ctx = ctx;
        this.routes = [...BY_NAME.values()].map((op) => {
            const names: string[] = [];
            const source = op.path.replace(/\{(\w+)\}/g, (_m, name: string) => {
                names.push(name);
                return "([^/]+)";
            });
            return { op, pattern: new RegExp(`^${source}$`), names };
        });
    }

    /** The operation for a request path and its path parameters, or "method" if only the method is wrong. */
    match(
        method: string,
        path: string,
    ): { op: Operation; params: Record<string, string> } | "method" | null {
        let wrongMethod = false;
        for (const route of this.routes) {
            const m = route.pattern.exec(path);
            if (!m) continue;
            if (route.op.method !== method) {
                wrongMethod = true;
                continue;
            }
            const params: Record<string, string> = {};
            route.names.forEach((name, i) => {
                params[name] = decodeURIComponent(m[i + 1] as string);
            });
            return { op: route.op, params };
        }
        return wrongMethod ? "method" : null;
    }

    /** Calls one operation. Errors the caller can act on become a status and a message. */
    async call(
        who: Principal,
        _ip: string,
        name: string,
        raw: P,
        fromStrings = false,
    ): Promise<CallResult> {
        try {
            // Counted before anything else, so refused calls (each one logged) count too.
            if (who.kind === "key")
                this.ctx.limiter.take("key", String(who.keyId), [
                    this.ctx.settings.keyRequestsPerMinute,
                    60_000,
                ]);
            const op = BY_NAME.get(name);
            if (op === undefined) throw new ApiError(404, `no operation called ${name}`);
            this.authorize(op, who, raw);
            const { params, dryRun } = validate(op, raw, fromStrings);
            return await this.run(op, who, params, dryRun);
        } catch (err) {
            if (err instanceof ApiError) {
                if ((err.status === 401 || err.status === 403) && who.kind !== "anonymous")
                    activity(this.ctx, actor(who), `denied.${name}`, "", err.message);
                return {
                    status: err.status,
                    data: { error: err.message },
                    ...(err.retryAfter === null ? {} : { retryAfter: err.retryAfter }),
                };
            }
            if (err instanceof URIError) return { status: 400, data: { error: "malformed URL" } };
            throw err;
        }
    }

    /**
     * Admins may call anything but the operator's commands. A tenant key reaches only its own
     * tenant, and only with the scope the operation needs; a viewer token likewise, and only the
     * operations the viewer uses. Another tenant's data answers 404, as if it did not exist.
     */
    private authorize(op: Operation, who: Principal, raw: P): void {
        if (op.access === "public") return;
        if (op.access === "operator") {
            if (who.kind !== "operator")
                throw forbidden("only the auditkeep CLI on the server can do this");
            return;
        }
        if (who.kind === "anonymous") throw unauthorized();
        if (isAdmin(who)) return;
        if (op.access === "admin") throw forbidden("this needs an admin");
        const tenant = raw.tenant;
        if (who.kind === "key") {
            if (who.tenant !== tenant) throw notFound("no such tenant");
            if (!who.scopes.includes(op.access))
                throw forbidden(`this key lacks the ${op.access} scope`);
            return;
        }
        if (who.kind === "viewer") {
            if (op.viewer === undefined) throw forbidden("viewer tokens can't do this");
            if (who.tenant !== tenant) throw notFound("no such tenant");
            if (!who.scopes.includes(op.viewer)) throw forbidden("this viewer token can't export");
            return;
        }
        throw unauthorized();
    }

    private async run(
        op: Operation,
        who: Principal,
        params: P,
        dryRun: boolean,
    ): Promise<CallResult> {
        const ctx = this.ctx;
        if (op.name === "health") {
            ctx.db.get("SELECT 1");
            return { status: 200, data: { status: "ok", name: "auditkeep", version: VERSION } };
        }
        if (op.file) {
            const file = exportFile(ctx, op, params);
            // Which filters, not their values: actor and target IDs are the tenant's data, and the
            // activity log outlives a tenant's deletion.
            const { tenant, format, ...filters } = params;
            activity(ctx, actor(who), `export.${op.name}`, String(tenant), {
                format: format ?? null,
                filters: Object.keys(filters),
            });
            return { status: 200, data: null, file };
        }
        const handler = HANDLERS[op.name as keyof typeof HANDLERS];
        // Reads may wait (a long verification takes turns); changes run in one transaction.
        if (!isChange(op)) return { status: 200, data: await handler(ctx, who, params) };
        // A viewer token is signed, not stored: undoing the call would not undo the token.
        if (dryRun && op.name === "createViewerToken")
            throw badRequest("viewer tokens can't be minted as a dry run");
        if (dryRun)
            return {
                status: 200,
                data: { dryRun: true, result: ctx.db.rollback(() => handler(ctx, who, params)) },
            };
        const data = ctx.db.tx(() => handler(ctx, who, params));
        // Deleted rows are overwritten in the database; this also clears them from the log.
        if (op.name === "deleteTenant" || op.name === "applyRetention") ctx.db.flush();
        return { status: /^(create|record)/.test(op.name) ? 201 : 200, data };
    }
}
