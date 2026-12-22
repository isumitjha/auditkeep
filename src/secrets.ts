import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

// Stream credentials at rest: AES-256-GCM with a fresh 96-bit nonce for every value, under a
// key from AUDITKEEP_SECRETS_KEY that never touches the database. The associated data names
// the tenant, the stream type and where the credential is sent, so a stored value copied onto
// another stream does not open.
//
//   v1.<base64url nonce>.<base64url ciphertext and 16-byte tag>

const VERSION = "v1";
const TAG_BYTES = 16;

export class SecretsKeyError extends Error {}

/** The key: 32 bytes in base64, as `auditkeep keygen` prints it. */
export function secretsKeyFrom(text: string): Buffer {
    const value = text.trim();
    const key = Buffer.from(value, "base64");
    if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(value) || key.length !== 32)
        throw new SecretsKeyError("must be 32 bytes in base64 (see `auditkeep keygen`)");
    return key;
}

export function seal(key: Buffer, plain: string, aad: string): string {
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(Buffer.from(aad));
    const body = Buffer.concat([cipher.update(plain, "utf8"), cipher.final(), cipher.getAuthTag()]);
    return `${VERSION}.${nonce.toString("base64url")}.${body.toString("base64url")}`;
}

/** The plain value, or null if this key (or this associated data) does not open it. */
export function open(key: Buffer, sealed: string, aad: string): string | null {
    const [version, n = "", b = ""] = sealed.split(".");
    const nonce = Buffer.from(n, "base64url");
    const body = Buffer.from(b, "base64url");
    if (version !== VERSION || nonce.length !== 12 || body.length < TAG_BYTES) return null;
    try {
        const decipher = createDecipheriv("aes-256-gcm", key, nonce);
        decipher.setAAD(Buffer.from(aad));
        decipher.setAuthTag(body.subarray(body.length - TAG_BYTES));
        return Buffer.concat([
            decipher.update(body.subarray(0, body.length - TAG_BYTES)),
            decipher.final(),
        ]).toString("utf8");
    } catch {
        return null;
    }
}

/** What the API shows of a credential: its last four characters, if it is long enough to spare them. */
export const hint = (secret: string) => (secret.length >= 16 ? `…${secret.slice(-4)}` : "…");
