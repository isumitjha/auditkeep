import { Api } from "./api.ts";
import { Auth } from "./auth.ts";
import { type Ctx, DEFAULT_SETTINGS, type Settings } from "./core/context.ts";
import { Db } from "./db.ts";
import { Limiter } from "./limits.ts";
import { type NetDeps, realNet } from "./net.ts";
import { Web } from "./web.ts";

export interface App {
    db: Db;
    ctx: Ctx;
    api: Api;
    web: Web;
}

export interface AppOptions {
    dbPath: string;
    baseUrl: string;
    settings?: Partial<Settings>;
    now?: () => number;
    log?: (m: string) => void;
    net?: NetDeps;
}

export function openApp(o: AppOptions): App {
    const now = o.now ?? Date.now;
    const log = o.log ?? (() => {});
    const db = new Db(o.dbPath);
    const ctx: Ctx = {
        db,
        auth: new Auth(db, now),
        limiter: new Limiter(now),
        baseUrl: o.baseUrl,
        now,
        settings: { ...DEFAULT_SETTINGS, ...o.settings },
        net: o.net ?? realNet,
        log,
    };
    const api = new Api(ctx);
    const web = new Web({ api, baseUrl: o.baseUrl, log });
    return { db, ctx, api, web };
}
