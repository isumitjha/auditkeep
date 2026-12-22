import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { type Client, safeSegment } from "./client.ts";
import { isChange, OPERATIONS, type Operation } from "./operations.ts";
import { VERSION } from "./version.ts";

// An MCP server over stdio (newline-delimited JSON-RPC 2.0). Its tools are the read-only API
// operations: searching events, reading checkpoints, checking a chain, and the state of tenants
// and streams. It can't change anything; downloads and operations that hand out secrets are
// left out. Over HTTP it acts as the API key it was given, so a tenant key sees one tenant.

const PROTOCOLS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const toolName = (op: Operation) => op.name.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);

export const TOOLS = OPERATIONS.filter(
    (op) => !op.secret && !op.file && !isChange(op) && op.access !== "public",
);

function inputSchema(op: Operation) {
    const properties: Record<string, unknown> = {};
    for (const p of op.params)
        properties[p.name] = {
            type: p.type,
            description: p.description,
            ...(p.enum ? { enum: [...p.enum] } : {}),
        };
    return {
        type: "object",
        properties,
        required: op.params.filter((p) => p.required).map((p) => p.name),
        additionalProperties: false,
    };
}

type Message = {
    jsonrpc?: string;
    id?: string | number | null;
    method?: string;
    params?: Record<string, unknown>;
};

export class McpServer {
    private readonly client: Client;

    constructor(client: Client) {
        this.client = client;
    }

    tools() {
        return TOOLS.map((op) => ({
            name: toolName(op),
            description: `${op.summary}.`,
            inputSchema: inputSchema(op),
            annotations: { readOnlyHint: true, destructiveHint: false },
        }));
    }

    /** Answers one JSON-RPC message; null for notifications, which get no answer. */
    async handle(msg: Message): Promise<Record<string, unknown> | null> {
        const reply = (result: unknown) => ({ jsonrpc: "2.0", id: msg.id ?? null, result });
        const error = (code: number, message: string) => ({
            jsonrpc: "2.0",
            id: msg.id ?? null,
            error: { code, message },
        });
        if (msg.id === undefined) return null;
        switch (msg.method) {
            case "initialize": {
                const asked = String(msg.params?.protocolVersion ?? "");
                return reply({
                    protocolVersion: PROTOCOLS.includes(asked) ? asked : PROTOCOLS[0],
                    capabilities: { tools: {} },
                    serverInfo: { name: "auditkeep", version: VERSION },
                    instructions:
                        "Read-only access to audit events: search them, read checkpoints, check a tenant's hash chain, and see tenants and stream delivery.",
                });
            }
            case "ping":
                return reply({});
            case "tools/list":
                return reply({ tools: this.tools() });
            case "tools/call": {
                const name = String(msg.params?.name ?? "");
                const op = TOOLS.find((o) => toolName(o) === name);
                if (op === undefined) return error(-32602, `unknown tool ${name}`);
                const given = msg.params?.arguments ?? {};
                if (typeof given !== "object" || given === null || Array.isArray(given))
                    return error(-32602, "arguments must be an object");
                const args = { ...(given as Record<string, unknown>) };
                const known = new Set(op.params.map((p) => p.name));
                const unknown = Object.keys(args).find((k) => !known.has(k));
                if (unknown !== undefined)
                    return error(-32602, `${name} has no argument ${unknown}`);
                const unsafe = op.params.find(
                    (p) => p.in === "path" && p.name in args && !safeSegment(args[p.name]),
                );
                if (unsafe !== undefined)
                    return error(-32602, `${unsafe.name} must be one ID, not a path`);
                const r = await this.client.call(op.name, args);
                return reply({
                    content: [{ type: "text", text: JSON.stringify(r.data, null, 2) }],
                    isError: r.status >= 400,
                });
            }
            default:
                return error(-32601, `method not found: ${msg.method}`);
        }
    }
}

export async function serveStdio(
    server: McpServer,
    input: Readable,
    output: Writable,
): Promise<void> {
    const lines = createInterface({ input, crlfDelay: Number.POSITIVE_INFINITY });
    for await (const line of lines) {
        if (line.trim() === "") continue;
        let msg: Message;
        try {
            msg = JSON.parse(line);
        } catch {
            output.write(
                `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } })}\n`,
            );
            continue;
        }
        if (typeof msg !== "object" || msg === null || Array.isArray(msg)) {
            output.write(
                `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "invalid request" } })}\n`,
            );
            continue;
        }
        const answer = await server.handle(msg).catch((err: unknown) => ({
            jsonrpc: "2.0",
            id: msg.id ?? null,
            error: { code: -32603, message: err instanceof Error ? err.message : String(err) },
        }));
        if (answer !== null) output.write(`${JSON.stringify(answer)}\n`);
    }
}
