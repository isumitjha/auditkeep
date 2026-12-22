import { createHash, createHmac } from "node:crypto";

// Presigned URLs (AWS Signature Version 4, query-string form). Each hourly file goes up with a
// presigned PUT. Works with any S3-compatible store that accepts presigned URLs.

export interface S3Target {
    endpoint: string;
    region: string;
    bucket: string;
    pathStyle: boolean;
    accessKeyId: string;
    secretAccessKey: string;
}

/** RFC 3986 encoding, which SigV4 requires (encodeURIComponent leaves !'()* alone). */
function uriEncode(text: string): string {
    return encodeURIComponent(text).replace(
        /[!'()*]/g,
        (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
    );
}

const hmac = (key: Buffer | string, data: string) =>
    createHmac("sha256", key).update(data).digest();

export function presignPut(s3: S3Target, key: string, now: number, expiresSeconds = 300): string {
    const endpoint = new URL(s3.endpoint);
    const host = s3.pathStyle ? endpoint.host : `${s3.bucket}.${endpoint.host}`;
    const objectPath = key.split("/").map(uriEncode).join("/");
    const path = s3.pathStyle ? `/${uriEncode(s3.bucket)}/${objectPath}` : `/${objectPath}`;
    const stamp = new Date(now)
        .toISOString()
        .replace(/[-:]/g, "")
        .replace(/\.\d{3}/, "");
    const day = stamp.slice(0, 8);
    const scope = `${day}/${s3.region}/s3/aws4_request`;
    const canonicalQuery = [
        ["X-Amz-Algorithm", "AWS4-HMAC-SHA256"],
        ["X-Amz-Credential", `${s3.accessKeyId}/${scope}`],
        ["X-Amz-Date", stamp],
        ["X-Amz-Expires", String(expiresSeconds)],
        ["X-Amz-SignedHeaders", "host"],
    ]
        .map(([k, v]) => `${uriEncode(k as string)}=${uriEncode(v as string)}`)
        .sort()
        .join("&");
    const canonical = [
        "PUT",
        path,
        canonicalQuery,
        `host:${host}`,
        "",
        "host",
        "UNSIGNED-PAYLOAD",
    ].join("\n");
    const toSign = [
        "AWS4-HMAC-SHA256",
        stamp,
        scope,
        createHash("sha256").update(canonical).digest("hex"),
    ].join("\n");
    let signingKey = hmac(`AWS4${s3.secretAccessKey}`, day);
    for (const part of [s3.region, "s3", "aws4_request"]) signingKey = hmac(signingKey, part);
    const signature = createHmac("sha256", signingKey).update(toSign).digest("hex");
    return `${endpoint.protocol}//${host}${path}?${canonicalQuery}&X-Amz-Signature=${signature}`;
}
