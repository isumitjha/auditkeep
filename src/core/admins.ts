import {
    checkPassword,
    checkTotp,
    dummyHash,
    hashPassword,
    newSecret,
    newTotpSecret,
    otpauthUri,
} from "../auth.ts";
import { ApiError, conflict, notFound } from "../errors.ts";
import { ipKey } from "../limits.ts";
import { normalizeEmail } from "../text.ts";
import { activity, actor, type Ctx, type P, type Principal } from "./context.ts";

export interface AdminRow {
    id: number;
    email: string;
    password_hash: string;
    totp_secret: string;
    totp_last_step: number;
}

function email(value: unknown): string {
    const e = normalizeEmail(String(value ?? ""));
    if (e === null) throw new ApiError(400, "email is not a valid address");
    return e;
}

function credentials(address: string) {
    const password = newSecret(18);
    const totpSecret = newTotpSecret();
    return {
        password,
        totpSecret,
        otpauth: otpauthUri(totpSecret, address, "auditkeep"),
        hash: hashPassword(password),
    };
}

export function adminById(ctx: Ctx, id: number): AdminRow | null {
    return ctx.db.get<AdminRow>("SELECT * FROM admins WHERE id = $id", { id }) ?? null;
}

export function createAdmin(ctx: Ctx, who: Principal, p: P) {
    const address = email(p.email);
    if (ctx.db.get("SELECT 1 FROM admins WHERE email = $e", { e: address }) !== undefined)
        throw conflict("an admin with that email already exists");
    const c = credentials(address);
    const { id } = ctx.db.run(
        "INSERT INTO admins (email, password_hash, totp_secret, created_at) VALUES ($e, $h, $t, $now)",
        { e: address, h: c.hash, t: c.totpSecret, now: ctx.now() },
    );
    activity(ctx, actor(who), "admin.create", address);
    return {
        admin: { id, email: address },
        credentials: { password: c.password, totpSecret: c.totpSecret, otpauth: c.otpauth },
    };
}

export function resetAdmin(ctx: Ctx, who: Principal, p: P) {
    const address = email(p.email);
    const row = ctx.db.get<AdminRow>("SELECT * FROM admins WHERE email = $e", { e: address });
    if (row === undefined) throw notFound("no admin with that email");
    const c = credentials(address);
    ctx.db.run(
        "UPDATE admins SET password_hash = $h, totp_secret = $t, totp_last_step = 0 WHERE id = $id",
        { id: row.id, h: c.hash, t: c.totpSecret },
    );
    ctx.db.run("DELETE FROM sessions WHERE admin_id = $id", { id: row.id });
    activity(ctx, actor(who), "admin.reset", address);
    return {
        admin: { id: row.id, email: address },
        credentials: { password: c.password, totpSecret: c.totpSecret, otpauth: c.otpauth },
    };
}

/**
 * Password and TOTP code. Rate-limited per address, per account from each address, and, for
 * wrong codes after a right password, per account from every address together: whoever has
 * the password can't guess codes from many addresses, and strangers can't lock the account.
 */
export function signIn(ctx: Ctx, ip: string, rawEmail: string, password: string, code: string) {
    const address = normalizeEmail(rawEmail) ?? rawEmail.trim().toLowerCase().slice(0, 254);
    ctx.limiter.take("loginIp", ipKey(ip));
    ctx.limiter.take("loginEmail", `${ipKey(ip)}\u0000${address}`);
    const row = ctx.db.get<AdminRow>("SELECT * FROM admins WHERE email = $e", { e: address });
    const passwordOk = checkPassword(password, row?.password_hash ?? dummyHash());
    const fail = () => {
        activity(ctx, `ip:${ip}`, "signin.failed", address);
        return new ApiError(401, "wrong email, password or code");
    };
    if (row === undefined || !passwordOk) throw fail();
    const account = `admin:${row.id}`;
    ctx.limiter.check("codeAccount", account);
    const step = checkTotp(row.totp_secret, code.trim(), ctx.now(), row.totp_last_step);
    if (step === null) {
        ctx.limiter.count("codeAccount", account);
        throw fail();
    }
    ctx.db.run("UPDATE admins SET totp_last_step = $s WHERE id = $id", { s: step, id: row.id });
    activity(ctx, `admin:${row.email}`, "signin", row.email, { ip });
    return row;
}
