import { SCOPES } from "./auth.ts";
import type { EventJson } from "./core/events.ts";
import type { listSchemas } from "./core/schemas.ts";
import type { getStream, listDeadLetters, listStreams } from "./core/streams.ts";
import type { getTenant, listActivity, listKeys, listTenants } from "./core/tenants.ts";
import type { Checkpoint } from "./core/verify.ts";
import { Html, html } from "./html.ts";
import { VERSION } from "./version.ts";

// Server-rendered pages, each drawn from JSON API answers. Every value goes through the
// escaping `html` tag, and pages carry no scripts: forms and links only.

export type { EventJson };
export type TenantList = ReturnType<typeof listTenants>;
export type TenantResult = ReturnType<typeof getTenant>;
export type TenantJson = TenantResult["tenant"];
export type KeyList = ReturnType<typeof listKeys>;
export type KeyJson = KeyList["keys"][number];
export type StreamList = ReturnType<typeof listStreams>;
export type StreamResult = ReturnType<typeof getStream>;
export type StreamJson = StreamResult["stream"];
export type DeadLetterList = ReturnType<typeof listDeadLetters>;
export type CheckpointList = { checkpoints: Checkpoint[] };
export type SchemaList = ReturnType<typeof listSchemas>;
export type ActivityList = ReturnType<typeof listActivity>;
export interface EventPage {
    events: EventJson[];
    next: number | null;
}

export interface Chrome {
    csrf: string;
    email: string | null;
    path: string;
}

export interface ViewerChrome {
    tenant: string;
    token: string;
    canExport: boolean;
    expiresAt: string;
}

const csrfField = (c: Chrome) => html`<input type="hidden" name="_csrf" value="${c.csrf}">`;
const when = (t: string | null | undefined) =>
    t ? t.replace("T", " ").replace(/\.\d+Z$/, "Z") : "—";
const link = (path: string, params: Record<string, unknown>) => {
    const s = new URLSearchParams();
    for (const [k, v] of Object.entries(params))
        if (v !== undefined && v !== null && v !== "") s.set(k, String(v));
    const text = s.toString();
    return text ? `${path}?${text}` : path;
};

function shell(title: string, header: Html, body: Html, footer = true): string {
    return `<!doctype html>${html`<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title><link rel="stylesheet" href="/static/style.css"></head>
<body>${header}<main>${body}</main>${footer ? html`<footer>auditkeep ${VERSION}</footer>` : ""}</body></html>`}`;
}

function layout(title: string, c: Chrome | null, body: Html, section = ""): string {
    const nav =
        c?.email != null
            ? html`<nav>
                  <a href="/admin" ${section === "tenants" ? new Html('aria-current="page"') : ""}>Tenants</a>
                  <a href="/admin/schemas" ${section === "schemas" ? new Html('aria-current="page"') : ""}>Schemas</a>
                  <a href="/admin/activity" ${section === "activity" ? new Html('aria-current="page"') : ""}>Activity</a>
                  <a href="/openapi.json">API</a>
              </nav>
              <form method="post" action="/logout" class="inline">${csrfField(c)}<button class="link" type="submit">Sign out</button></form>`
            : "";
    return shell(
        title,
        html`<header class="top"><div class="bar"><a class="brand" href="/admin">auditkeep</a>${nav}</div></header>`,
        body,
    );
}

/** A form that calls one API operation and comes back to `back`. */
function opForm(
    c: Chrome,
    op: string,
    back: string,
    fields: Html | string,
    button: string,
    cls = "",
): Html {
    return html`<form method="post" action="/admin/do/${op}" class="${cls}">${csrfField(c)}<input type="hidden" name="back" value="${back}">${fields}<button type="submit" class="${cls.includes("danger") ? "danger" : ""}">${button}</button></form>`;
}

export function messagePage(title: string, message: string, c: Chrome | null): string {
    const body = html`<div class="card narrow"><h1>${title}</h1><p>${message}</p></div>`;
    return c === null ? shell(title, html``, body, false) : layout(title, c, body);
}

export function loginPage(c: Chrome, next: string, error: string | null): string {
    return layout(
        "Sign in",
        c,
        html`<div class="card narrow"><h1>Sign in</h1>
        ${error ? html`<p class="error" role="alert">${error}</p>` : ""}
        <form method="post" action="/login">${csrfField(c)}<input type="hidden" name="next" value="${next}">
        <label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username" required>
        <label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required>
        <label for="code">Authenticator code</label><input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required>
        <button type="submit">Sign in</button></form></div>`,
    );
}

export function secretPage(
    c: Chrome,
    title: string,
    label: string,
    secret: string,
    back: string,
): string {
    return layout(
        title,
        c,
        html`<div class="card"><h1>${title}: ${label}</h1>
        <p>Copy it now: it is stored only as a hash and is not shown again.</p>
        <pre class="secret">${secret}</pre><p><a href="${back}">Done</a></p></div>`,
    );
}

function keyRows(c: Chrome, keys: KeyJson[], back: string): Html {
    if (keys.length === 0) return html`<p class="muted">No keys yet.</p>`;
    return html`<div class="scroll"><table><thead><tr><th>Label</th><th>Key</th><th>Scopes</th><th>Created</th><th>Last used</th><th></th></tr></thead><tbody>
    ${keys.map(
        (
            k,
        ) => html`<tr><td>${k.label}</td><td><code>${k.prefix}…</code></td><td>${k.scopes.join(" ")}</td><td>${when(k.createdAt)}</td><td>${when(k.lastUsedAt)}</td>
        <td>${k.revokedAt ? html`<span class="muted">revoked ${when(k.revokedAt)}</span>` : opForm(c, "revokeKey", back, html`<input type="hidden" name="key" value="${k.id}">`, "Revoke", "inline")}</td></tr>`,
    )}</tbody></table></div>`;
}

export function homePage(c: Chrome, data: TenantList, adminKeys: KeyJson[]): string {
    return layout(
        "Tenants",
        c,
        html`<h1>Tenants</h1>
        <p class="muted">Each tenant is one of your customers, with its own hash chain, keys, viewer and streams.</p>
        ${
            data.tenants.length === 0
                ? html`<p class="muted">No tenants yet.</p>`
                : html`<div class="scroll"><table><thead><tr><th>ID</th><th>Name</th><th>Events</th><th>Retention</th><th>Legal hold</th></tr></thead><tbody>
            ${data.tenants.map(
                (
                    t,
                ) => html`<tr><td><a href="/admin/tenants/${encodeURIComponent(t.id)}">${t.id}</a></td><td>${t.name}</td><td class="num">${t.events}</td>
                <td>${t.retentionDays ? `${t.retentionDays} days` : "forever"}</td><td>${t.legalHold ? "on" : "off"}</td></tr>`,
            )}</tbody></table></div>`
        }
        <h2>Add a tenant</h2>
        ${opForm(
            c,
            "createTenant",
            "/admin",
            html`<div class="grid"><div><label for="id">ID <span class="hint">Your ID for the customer</span></label><input id="id" name="id" required maxlength="100"></div>
            <div><label for="name">Name</label><input id="name" name="name" maxlength="200"></div>
            <div><label for="retentionDays">Retention in days <span class="hint">Empty keeps events forever</span></label><input id="retentionDays" name="retentionDays" type="number" min="1" max="36500"></div></div>`,
            "Add tenant",
        )}
        <h2>Admin keys</h2>
        <p class="muted">An admin key can do anything an admin can, for every tenant: use it from your backend to add tenants and their keys.</p>
        ${keyRows(c, adminKeys, "/admin")}
        ${opForm(c, "createKey", "/admin", html`<label for="label">Label</label><input id="label" name="label" required maxlength="80">`, "Create admin key")}
        <h2>Retention</h2>
        ${opForm(c, "applyRetention", "/admin", "", "Apply retention now")}`,
        "tenants",
    );
}

function delivery(s: StreamJson): Html {
    const d = s.delivery;
    const state = !s.enabled
        ? html`<span class="badge">disabled</span>`
        : d.attempts > 0
          ? html`<span class="badge bad">retrying (attempt ${d.attempts + 1} at ${when(d.nextAttemptAt)})</span>`
          : html`<span class="badge ok">ok</span>`;
    return html`${state} ${d.pending} pending, ${d.delivered} delivered${d.deadLetters > 0 ? html`, <strong>${d.deadLetters} dead-lettered</strong>` : ""}`;
}

export function tenantPage(
    c: Chrome,
    t: TenantJson,
    keys: KeyJson[],
    streams: StreamJson[],
    checkpoints: Checkpoint[],
): string {
    const back = `/admin/tenants/${encodeURIComponent(t.id)}`;
    const tenant = html`<input type="hidden" name="tenant" value="${t.id}">`;
    return layout(
        t.name,
        c,
        html`<h1>${t.name} <span class="muted small">${t.id}</span></h1>
        <p><a class="button" href="${back}/viewer">Open its audit log</a></p>
        <div class="grid">
        <div class="card stat"><div class="muted small">Events kept</div><div class="value">${t.events}</div></div>
        <div class="card stat"><div class="muted small">Chain head</div><div class="value">seq ${t.chain.headSeq}</div><code class="small wrap">${t.chain.headHash}</code></div>
        <div class="card stat"><div class="muted small">Oldest kept</div><div class="value">seq ${t.chain.firstSeq}</div></div>
        </div>
        <h2>Settings</h2>
        ${opForm(
            c,
            "updateTenant",
            back,
            html`${tenant}<div class="grid"><div><label for="name">Name</label><input id="name" name="name" value="${t.name}" maxlength="200"></div>
            <div><label for="retentionDays">Retention in days <span class="hint">0 keeps events forever</span></label><input id="retentionDays" name="retentionDays" type="number" min="0" max="36500" value="${t.retentionDays ?? 0}"></div>
            <div><label for="legalHold">Legal hold <span class="hint">Nothing is deleted while it is on</span></label><select id="legalHold" name="legalHold"><option value="false">off</option><option value="true" ${t.legalHold ? new Html("selected") : ""}>on</option></select></div></div>`,
            "Save",
        )}
        <h2>API keys</h2>
        ${keyRows(c, keys, back)}
        ${opForm(
            c,
            "createKey",
            back,
            html`${tenant}<label for="klabel">Label</label><input id="klabel" name="label" required maxlength="80">
            <fieldset><legend>Scopes</legend>${SCOPES.map((s) => html`<label class="check"><input type="checkbox" name="scopes" value="${s}" ${s === "events:write" ? new Html("checked") : ""}> ${s}</label>`)}</fieldset>`,
            "Create key",
        )}
        <h2>Streams</h2>
        ${
            streams.length === 0
                ? html`<p class="muted">No streams. Create them through the API or CLI (see the README).</p>`
                : html`<div class="scroll"><table><thead><tr><th>Name</th><th>Type</th><th>Delivery</th><th>Last success</th><th>Last error</th></tr></thead><tbody>
            ${streams.map(
                (
                    s,
                ) => html`<tr><td><a href="${back}/streams/${s.id}">${s.name}</a></td><td>${s.type}</td><td>${delivery(s)}</td>
                <td>${when(s.delivery.lastSuccessAt)}</td><td class="wrap">${s.delivery.lastError ?? "—"}</td></tr>`,
            )}</tbody></table></div>`
        }
        <h2>Checkpoints</h2>
        <p class="muted">Signed records of the chain's head. Customers who keep one can later prove nothing before it changed and nothing was cut off the end.</p>
        ${opForm(c, "createCheckpoint", back, tenant, "Checkpoint now")}
        ${
            checkpoints.length === 0
                ? html`<p class="muted">None yet.</p>`
                : html`<div class="scroll"><table><thead><tr><th>Made</th><th>Type</th><th>Head</th><th>Oldest kept</th></tr></thead><tbody>
            ${checkpoints
                .slice(0, 20)
                .map(
                    (cp) =>
                        html`<tr><td>${when(cp.created_at)}</td><td>${cp.type}</td><td>seq ${cp.seq}</td><td>seq ${cp.first_seq}</td></tr>`,
                )}</tbody></table></div>`
        }
        <h2>Delete this tenant</h2>
        <p class="muted">Deletes every event, checkpoint, key and stream it has, for good. Copies already sent to streams and backups are not touched.</p>
        ${opForm(
            c,
            "deleteTenant",
            back,
            html`${tenant}<label for="confirm">Type the tenant ID to confirm</label><input id="confirm" name="confirm" required>`,
            "Delete tenant",
            "danger",
        )}`,
        "tenants",
    );
}

export function streamPage(c: Chrome, s: StreamJson, dead: DeadLetterList["deadLetters"]): string {
    const back = `/admin/tenants/${encodeURIComponent(s.tenant)}/streams/${s.id}`;
    const ids = html`<input type="hidden" name="tenant" value="${s.tenant}"><input type="hidden" name="stream" value="${s.id}">`;
    return layout(
        s.name,
        c,
        html`<p><a href="/admin/tenants/${encodeURIComponent(s.tenant)}">← ${s.tenant}</a></p>
        <h1>${s.name} <span class="muted small">${s.type}</span></h1>
        <p>${delivery(s)}</p>
        <dl class="facts"><dt>Cursor</dt><dd>seq ${s.delivery.cursorSeq} of ${s.delivery.headSeq}</dd>
        <dt>Last success</dt><dd>${when(s.delivery.lastSuccessAt)}</dd>
        <dt>Last error</dt><dd class="wrap">${s.delivery.lastError ?? "—"} ${s.delivery.lastErrorAt ? html`<span class="muted">(${when(s.delivery.lastErrorAt)})</span>` : ""}</dd>
        <dt>Settings</dt><dd><pre>${JSON.stringify(s.config, null, 2)}</pre></dd></dl>
        ${opForm(c, "updateStream", back, html`${ids}<input type="hidden" name="enabled" value="${s.enabled ? "false" : "true"}">`, s.enabled ? "Disable" : "Enable")}
        <h2>Dead letters</h2>
        ${dead.some((d) => d.status === "dead") ? opForm(c, "retryAllDeadLetters", back, ids, "Retry all") : ""}
        ${
            dead.length === 0
                ? html`<p class="muted">None.</p>`
                : html`<div class="scroll"><table><thead><tr><th>Events</th><th>Error</th><th>Status</th><th>When</th><th></th></tr></thead><tbody>
            ${dead.map(
                (
                    d,
                ) => html`<tr><td>seq ${d.fromSeq}–${d.toSeq}</td><td class="wrap">${d.error}</td><td>${d.status}</td><td>${when(d.updatedAt)}</td>
                <td>${d.status === "dead" ? opForm(c, "retryDeadLetter", back, html`${ids}<input type="hidden" name="deadLetter" value="${d.id}">`, "Retry", "inline") : ""}</td></tr>`,
            )}</tbody></table></div>`
        }`,
        "tenants",
    );
}

export function schemasPage(c: Chrome, data: SchemaList): string {
    return layout(
        "Schemas",
        c,
        html`<h1>Action schemas</h1>
        <p class="muted">Events whose action has a schema must match it. ${data.strict ? "Actions without a schema are refused (AUDITKEEP_STRICT_ACTIONS)." : "Actions without a schema are accepted."}</p>
        ${
            data.schemas.length === 0
                ? html`<p class="muted">No schemas yet.</p>`
                : html`<div class="scroll"><table><thead><tr><th>Action</th><th>Schema</th><th>Updated</th><th></th></tr></thead><tbody>
            ${data.schemas.map(
                (
                    s,
                ) => html`<tr><td><code>${s.action}</code></td><td><pre>${JSON.stringify(s.schema, null, 2)}</pre></td><td>${when(s.updatedAt)}</td>
                <td>${opForm(c, "deleteSchema", "/admin/schemas", html`<input type="hidden" name="action" value="${s.action}">`, "Remove", "inline")}</td></tr>`,
            )}</tbody></table></div>`
        }
        <h2>Set a schema</h2>
        ${opForm(
            c,
            "putSchema",
            "/admin/schemas",
            html`<label for="action">Action</label><input id="action" name="action" required maxlength="128" placeholder="user.signed_in">
            <label for="schema">Schema (JSON)</label><textarea id="schema" name="schema" rows="6" required>{"target": "optional", "metadata": {"method": "string"}, "additionalMetadata": true}</textarea>`,
            "Save schema",
        )}`,
        "schemas",
    );
}

export function activityPage(c: Chrome, data: ActivityList): string {
    return layout(
        "Activity",
        c,
        html`<h1>Activity</h1>
        <p class="muted">What admins, API keys, viewers and this server did here. It can't be edited or deleted.</p>
        <div class="scroll"><table><thead><tr><th>When</th><th>Who</th><th>What</th><th>Subject</th><th>Detail</th></tr></thead><tbody>
        ${data.activity.map(
            (a) =>
                html`<tr><td>${when(a.at)}</td><td>${a.actor}</td><td>${a.action}</td><td>${a.subject}</td><td class="wrap small">${a.detail}</td></tr>`,
        )}</tbody></table></div>
        ${data.next ? html`<p><a href="${link("/admin/activity", { before: data.next })}">Older</a></p>` : ""}`,
        "activity",
    );
}

// --- the viewer -------------------------------------------------------------------------------

function viewerShell(view: ViewerChrome, title: string, body: Html): string {
    return shell(
        title,
        html`<header class="top"><div class="bar"><a class="brand" href="${link("/viewer", { token: view.token })}">${view.tenant}: audit log</a></div></header>`,
        body,
        false,
    );
}

const actorText = (e: EventJson) => e.actor.name ?? e.actor.id;

export function viewerPage(
    view: ViewerChrome,
    q: Record<string, unknown>,
    data: EventPage | null,
    error: string | null,
): string {
    const filters = {
        actor: q.actor,
        action: q.action,
        target: q.target,
        from: q.from,
        to: q.to,
        metadata: q.metadata,
    };
    const field = (name: keyof typeof filters, label: string, hint: string, type = "text") =>
        html`<div><label for="${name}">${label} <span class="hint">${hint}</span></label><input id="${name}" name="${name}" type="${type}" value="${String(filters[name] ?? "")}"></div>`;
    return viewerShell(
        view,
        "Audit log",
        html`<form method="get" action="/viewer" class="filters"><input type="hidden" name="token" value="${view.token}">
        <div class="grid">${field("actor", "Actor", "ID")}${field("action", "Action", "or prefix, such as user.*")}${field("target", "Target", "ID")}${field("from", "From", "date, UTC", "date")}${field("to", "To", "date, UTC", "date")}${field("metadata", "Metadata", "key=value")}</div>
        <button type="submit">Search</button> <a href="${link("/viewer", { token: view.token })}">Clear</a></form>
        ${error ? html`<p class="error" role="alert">${error}</p>` : ""}
        ${
            view.canExport
                ? html`<p class="small">Download: <a href="${link("/viewer/export", { token: view.token, format: "csv", ...filters })}">CSV</a> ·
                <a href="${link("/viewer/export", { token: view.token, format: "jsonl", ...filters })}">JSON lines</a> ·
                <a href="${link("/viewer/bundle", { token: view.token })}">verification bundle</a></p>`
                : ""
        }
        ${
            data === null
                ? ""
                : data.events.length === 0
                  ? html`<p class="muted">No events match.</p>`
                  : html`<div class="scroll"><table class="events"><thead><tr><th>When (UTC)</th><th>Actor</th><th>Action</th><th>Target</th><th>IP</th></tr></thead><tbody>
            ${data.events.map(
                (
                    e,
                ) => html`<tr><td><a href="${link(`/viewer/events/${encodeURIComponent(e.id)}`, { token: view.token })}">${when(e.occurred_at)}</a></td>
                <td>${actorText(e)}</td><td><code>${e.action}</code></td><td>${e.target ? (e.target.name ?? e.target.id) : "—"}</td><td>${e.context.ip ?? "—"}</td></tr>`,
            )}</tbody></table></div>
            ${data.next ? html`<p><a href="${link("/viewer", { token: view.token, ...filters, before: data.next })}">Older events</a></p>` : ""}`
        }
        <p class="muted small">This link stops working at ${when(view.expiresAt)}.</p>`,
    );
}

export function eventPage(view: ViewerChrome, e: EventJson): string {
    const party = (p: { id: string; type?: string; name?: string } | null) =>
        p === null
            ? "—"
            : html`${p.name ?? p.id}${p.name ? html` <span class="muted">(${p.id})</span>` : ""}${p.type ? html` <span class="badge">${p.type}</span>` : ""}`;
    return viewerShell(
        view,
        e.action,
        html`<p><a href="${link("/viewer", { token: view.token })}">← All events</a></p>
        <h1><code>${e.action}</code></h1>
        <dl class="facts">
        <dt>When</dt><dd>${when(e.occurred_at)} <span class="muted">(recorded ${when(e.received_at)})</span></dd>
        <dt>Actor</dt><dd>${party(e.actor)}</dd>
        <dt>Target</dt><dd>${party(e.target)}</dd>
        <dt>IP address</dt><dd>${e.context.ip ?? "—"}</dd>
        <dt>User agent</dt><dd class="wrap">${e.context.user_agent ?? "—"}</dd>
        <dt>Event ID</dt><dd><code>${e.id}</code></dd>
        <dt>Position</dt><dd>seq ${e.seq}</dd>
        <dt>Hash</dt><dd><code class="wrap">${e.hash}</code></dd>
        <dt>Previous hash</dt><dd><code class="wrap">${e.prev_hash}</code></dd>
        </dl>
        <h2>Metadata</h2><pre>${JSON.stringify(e.metadata, null, 2)}</pre>`,
    );
}
