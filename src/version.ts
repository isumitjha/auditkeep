import { readFileSync } from "node:fs";

/** The version in package.json, read at runtime so it is never repeated anywhere else. */
export const VERSION: string = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
).version;
