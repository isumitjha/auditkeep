import {
    createHash,
    createPrivateKey,
    createPublicKey,
    generateKeyPairSync,
    type KeyObject,
    sign,
    verify,
} from "node:crypto";
import { canonical } from "./canonical.ts";

// Checkpoints are signed with Ed25519. The private key comes from the environment as a 32-byte
// seed in base64 (what `auditkeep keygen` prints) or as a PKCS#8 PEM file; the public key is
// published at /api/v1/public-key for customers to keep.

const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");

export class KeyError extends Error {}

export function privateKeyFrom(text: string): KeyObject {
    const value = text.trim();
    try {
        if (value.startsWith("-----BEGIN")) {
            const key = createPrivateKey(value);
            if (key.asymmetricKeyType !== "ed25519") throw new KeyError("not an Ed25519 key");
            return key;
        }
        const seed = Buffer.from(value, "base64");
        if (seed.length !== 32) throw new KeyError("expected 32 bytes in base64");
        return createPrivateKey({
            key: Buffer.concat([PKCS8_ED25519, seed]),
            format: "der",
            type: "pkcs8",
        });
    } catch (err) {
        throw new KeyError(
            `the signing key is not an Ed25519 key (${err instanceof Error ? err.message : String(err)})`,
        );
    }
}

/** A public key from PEM or from the 32 raw bytes in base64. */
export function publicKeyFrom(text: string): KeyObject {
    const value = text.trim();
    try {
        if (value.startsWith("-----BEGIN")) {
            const key = createPublicKey(value);
            if (key.asymmetricKeyType !== "ed25519") throw new KeyError("not an Ed25519 key");
            return key;
        }
        const raw = Buffer.from(value, "base64");
        if (raw.length !== 32) throw new KeyError("expected 32 bytes in base64");
        return createPublicKey({
            key: Buffer.concat([SPKI_ED25519, raw]),
            format: "der",
            type: "spki",
        });
    } catch (err) {
        throw new KeyError(
            `not an Ed25519 public key (${err instanceof Error ? err.message : String(err)})`,
        );
    }
}

export function rawPublicKey(key: KeyObject): Buffer {
    const pub = key.type === "private" ? createPublicKey(key) : key;
    return (pub.export({ format: "der", type: "spki" }) as Buffer).subarray(SPKI_ED25519.length);
}

/** A short, stable name for a key: the first 16 hex digits of its SHA-256. */
export const keyId = (key: KeyObject) =>
    createHash("sha256").update(rawPublicKey(key)).digest("hex").slice(0, 16);

export function publicKeyInfo(key: KeyObject) {
    const pub = createPublicKey(key);
    return {
        algorithm: "Ed25519",
        keyId: keyId(key),
        publicKey: rawPublicKey(key).toString("base64"),
        pem: pub.export({ format: "pem", type: "spki" }).toString(),
    };
}

export function newSigningKey(): { seed: string; publicKey: string; keyId: string } {
    const { privateKey } = generateKeyPairSync("ed25519");
    const der = privateKey.export({ format: "der", type: "pkcs8" }) as Buffer;
    return {
        seed: der.subarray(PKCS8_ED25519.length).toString("base64"),
        publicKey: rawPublicKey(privateKey).toString("base64"),
        keyId: keyId(privateKey),
    };
}

/** Signs a record (every field but `signature`) as canonical JSON. */
export function signRecord<T extends Record<string, unknown>>(
    key: KeyObject,
    record: T,
): T & { signature: string } {
    const signature = sign(null, Buffer.from(canonical(record)), key).toString("base64");
    return { ...record, signature };
}

export function checkSignature(key: KeyObject, record: Record<string, unknown>): boolean {
    const { signature, ...rest } = record;
    if (typeof signature !== "string") return false;
    try {
        return verify(null, Buffer.from(canonical(rest)), key, Buffer.from(signature, "base64"));
    } catch {
        return false;
    }
}
