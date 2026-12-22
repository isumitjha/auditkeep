import { badRequest, notFound } from "../errors.ts";
import { activity, actor, type Ctx, type P, type Principal } from "./context.ts";

// Optional schemas per action. An event whose action has a schema must match it; with
// AUDITKEEP_STRICT_ACTIONS on, an action without a schema is refused.
//
//   {"target": "required", "metadata": {"plan": "string", "seats": "integer?"}, "additionalMetadata": false}

const TYPES = ["string", "number", "integer", "boolean", "object", "array", "any"] as const;
type FieldType = (typeof TYPES)[number];

export interface ActionSchema {
    target: "required" | "optional" | "forbidden";
    metadata: Record<string, { type: FieldType; optional: boolean }>;
    additionalMetadata: boolean;
}

export const ACTION = /^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$/;

export function parseSchema(raw: unknown): ActionSchema {
    if (typeof raw !== "object" || raw === null || Array.isArray(raw))
        throw badRequest("schema must be a JSON object");
    const r = raw as Record<string, unknown>;
    for (const k of Object.keys(r))
        if (!["target", "metadata", "additionalMetadata"].includes(k))
            throw badRequest(`schema has no field ${k}`);
    const target = r.target ?? "optional";
    if (target !== "required" && target !== "optional" && target !== "forbidden")
        throw badRequest("schema.target must be required, optional or forbidden");
    const metadata: ActionSchema["metadata"] = {};
    const fields = r.metadata ?? {};
    if (typeof fields !== "object" || fields === null || Array.isArray(fields))
        throw badRequest("schema.metadata must map field names to types");
    for (const [name, spec] of Object.entries(fields)) {
        const type = typeof spec === "string" ? spec.replace(/\?$/, "") : "";
        if (!TYPES.includes(type as FieldType) || name.length > 128)
            throw badRequest(
                `schema.metadata.${name} must be one of ${TYPES.join(", ")}, with ? when optional`,
            );
        metadata[name] = { type: type as FieldType, optional: (spec as string).endsWith("?") };
    }
    const additional = r.additionalMetadata ?? true;
    if (typeof additional !== "boolean")
        throw badRequest("schema.additionalMetadata must be true or false");
    return { target, metadata, additionalMetadata: additional };
}

function typeOk(type: FieldType, v: unknown): boolean {
    switch (type) {
        case "any":
            return true;
        case "integer":
            return Number.isInteger(v);
        case "array":
            return Array.isArray(v);
        case "object":
            return typeof v === "object" && v !== null && !Array.isArray(v);
        default:
            return typeof v === type;
    }
}

/** Why an event doesn't match its action's schema, or null if it does. */
export function schemaProblem(
    s: ActionSchema,
    e: { target: unknown; metadata: Record<string, unknown> },
): string | null {
    if (s.target === "required" && e.target === null) return "target is required for this action";
    if (s.target === "forbidden" && e.target !== null) return "this action takes no target";
    for (const [name, f] of Object.entries(s.metadata)) {
        if (!Object.hasOwn(e.metadata, name)) {
            if (!f.optional) return `metadata.${name} is required`;
        } else if (!typeOk(f.type, e.metadata[name])) {
            return `metadata.${name} must be ${f.type === "integer" ? "an integer" : `a ${f.type}`}`;
        }
    }
    if (!s.additionalMetadata) {
        const extra = Object.keys(e.metadata).find((k) => !Object.hasOwn(s.metadata, k));
        if (extra !== undefined) return `metadata.${extra} is not in this action's schema`;
    }
    return null;
}

export function schemaFor(ctx: Ctx, action: string): ActionSchema | null {
    const row = ctx.db.get<{ schema: string }>(
        "SELECT schema FROM action_schemas WHERE action = $a",
        { a: action },
    );
    return row ? (JSON.parse(row.schema) as ActionSchema) : null;
}

export function listSchemas(ctx: Ctx) {
    return {
        schemas: ctx.db
            .all<{ action: string; schema: string; updated_at: number }>(
                "SELECT action, schema, updated_at FROM action_schemas ORDER BY action",
            )
            .map((r) => ({
                action: r.action,
                schema: JSON.parse(r.schema) as ActionSchema,
                updatedAt: new Date(r.updated_at).toISOString(),
            })),
        strict: ctx.settings.strictActions,
    };
}

export function putSchema(ctx: Ctx, who: Principal, p: P) {
    const action = String(p.action);
    if (!ACTION.test(action) || action.length > 128)
        throw badRequest("action must be dot-separated words such as user.signed_in");
    const schema = parseSchema(p.schema);
    ctx.db.run(
        "INSERT INTO action_schemas (action, schema, updated_at) VALUES ($a, $s, $now) ON CONFLICT (action) DO UPDATE SET schema = excluded.schema, updated_at = excluded.updated_at",
        { a: action, s: JSON.stringify(schema), now: ctx.now() },
    );
    activity(ctx, actor(who), "schema.put", action, schema);
    return { action, schema };
}

export function deleteSchema(ctx: Ctx, who: Principal, p: P) {
    const action = String(p.action);
    if (ctx.db.run("DELETE FROM action_schemas WHERE action = $a", { a: action }).changes === 0)
        throw notFound("no schema for that action");
    activity(ctx, actor(who), "schema.delete", action);
    return { removed: action };
}
