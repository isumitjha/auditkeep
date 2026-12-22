// Helpers for text that other people control: event fields, tenant names, metadata.

const HTML_ESCAPES: Record<string, string> = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
};

/** Safe in HTML text and in quoted attributes. */
export function escapeHtml(text: string): string {
    return text.replace(/[&<>"']/g, (c) => HTML_ESCAPES[c] as string);
}

// biome-ignore lint/suspicious/noControlCharactersInRegex: matching them is the point
const CONTROL = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g;
// biome-ignore lint/suspicious/noControlCharactersInRegex: matching them is the point
export const HAS_CONTROL = /[\u0000-\u001f\u007f-\u009f]/;
// Bidirectional overrides can make text read differently from what it says.
const BIDI = /[‪-‮⁦-⁩]/g;

/** Text for a one-line field: control characters dropped, whitespace runs become one space. */
export function cleanLine(text: string): string {
    return text.replace(CONTROL, "").replace(BIDI, "").replace(/\s+/g, " ").trim();
}

/** Strips control characters, so stored text can't move the cursor or retitle a terminal. */
export function printable(text: string): string {
    return text
        .replace(/[\n\t]/g, " ")
        .replace(CONTROL, "")
        .replace(BIDI, "");
}

/** Cuts text to `max` characters, marking the cut. */
export function clip(text: string, max: number): string {
    return text.length <= max ? text : `${text.slice(0, max - 1)}…`;
}

const EMAIL = /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[^\s@<>()[\]\\,;:"]+$/;

/** A lower-cased email address, or null if it doesn't look like one. */
export function normalizeEmail(value: string): string | null {
    const email = value.trim().toLowerCase();
    return email.length <= 254 && EMAIL.test(email) && !HAS_CONTROL.test(email) ? email : null;
}

/**
 * One CSV cell. A cell a spreadsheet would read as a formula (=, +, -, @, tab or carriage
 * return first, also after leading spaces) gets a leading apostrophe, so it stays text.
 */
export function csvCell(value: unknown): string {
    let text = value === null || value === undefined ? "" : String(value);
    if (/^[\s]*[=+\-@\t\r]/.test(text)) text = `'${text}`;
    return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

export const csvRow = (cells: unknown[]) => `${cells.map(csvCell).join(",")}\r\n`;
