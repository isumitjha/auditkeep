import { describe, expect, it } from "vitest";
import { httpTransport, type OutRequest, pinnedLookup, send } from "../src/net.ts";

// The real node:http(s) transport, with no server and no DNS. fe80::1 has no interface scope,
// so connect() fails at once, inside the system call (EINVAL on Linux, EHOSTUNREACH or a
// sandbox's EPERM elsewhere): before a TLS socket has anything to name.

const request = (url: string): OutRequest => ({
    method: "POST",
    url: new URL(url),
    headers: { "content-type": "application/json" },
    body: "{}",
});
const UNREACHABLE = { address: "fe80::1", family: 6 as const };

describe("the HTTP transport", () => {
    it("rejects, and keeps the process up, when the pinned connection fails at once", async () => {
        for (const url of ["https://hooks.example.com/a", "http://hooks.example.com/a"])
            await expect(httpTransport(request(url), UNREACHABLE, 2_000)).rejects.toThrow(
                /connect \w+ fe80::1/,
            );
    });

    it("connects to the checked address, never to a fresh lookup of the host name", async () => {
        // The name resolves nowhere: an error about fe80::1 proves the connection used the pinned
        // address, where an unpinned request would fail looking the name up instead.
        const r = httpTransport(request("https://pin-test.invalid/a"), UNREACHABLE, 2_000);
        await expect(r).rejects.toThrow(/fe80::1/);
    });

    it("answers lookups later, never inside connect(), with exactly the pinned address", async () => {
        const answers: unknown[][] = [];
        const lookup = pinnedLookup({ address: "93.184.215.14", family: 4 });
        lookup("ignored.example", {}, (...a: unknown[]) => answers.push(a));
        lookup("ignored.example", { all: true }, (...a: unknown[]) => answers.push(a));
        expect(answers).toEqual([]);
        await new Promise((resolve) => process.nextTick(resolve));
        expect(answers).toEqual([
            [null, "93.184.215.14", 4],
            [null, [{ address: "93.184.215.14", family: 4 }]],
        ]);
    });

    it("dials what a fake resolver answered, through the checks and the real transport", async () => {
        // The operator allowed this host, so its link-local answer passes the checks. An error
        // about fe80::1 shows the real transport dialled the checked answer; a fresh lookup of
        // the made-up name would have failed differently.
        const lookups: string[] = [];
        const net = {
            resolve: async (host: string) => {
                lookups.push(host);
                return [UNREACHABLE];
            },
            transport: httpTransport,
        };
        for (const url of ["https://hooks.internal/a", "http://hooks.internal/a"])
            await expect(
                send(request(url), net, {
                    privateHosts: ["hooks.internal"],
                    followRedirects: false,
                }),
            ).rejects.toThrow(/^request to hooks\.internal failed: connect \w+ fe80::1/);
        expect(lookups).toEqual(["hooks.internal", "hooks.internal"]);
    });
});
