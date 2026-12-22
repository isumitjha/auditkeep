import { escapeHtml } from "./text.ts";

/** Markup that is already safe. Everything else interpolated into `html` is escaped. */
export class Html {
    readonly value: string;

    constructor(value: string) {
        this.value = value;
    }

    toString(): string {
        return this.value;
    }
}

function render(v: unknown): string {
    if (v instanceof Html) return v.value;
    if (Array.isArray(v)) return v.map(render).join("");
    if (v === null || v === undefined || v === false) return "";
    return escapeHtml(String(v));
}

/** A template tag that escapes every interpolated value, so titles and names can't become markup. */
export function html(strings: TemplateStringsArray, ...values: unknown[]): Html {
    let out = strings[0] ?? "";
    for (const [i, v] of values.entries()) out += render(v) + (strings[i + 1] ?? "");
    return new Html(out);
}
