import { Duplex } from "node:stream";
import { describe, expect, it } from "vitest";
import {
    type Connect,
    httpTransport,
    type NetDeps,
    type OutRequest,
    pinnedLookup,
    send,
} from "../src/net.ts";

// The real node:http(s) transport, with no server, DNS or network: the connection is a stand-in
// that looks the host up the way net.connect does (through the request's lookup when it has
// one), records the address it would dial, then fails at once or never answers.

const request = (url: string): OutRequest => ({
    method: "POST",
    url: new URL(url),
    headers: { "content-type": "application/json" },
    body: "{}",
});
const PINNED = { address: "fe80::1", family: 6 as const };

function fakeConnect(outcome: "fails at once" | "never answers") {
    const dialled: string[] = [];
    const connect: Connect = (opts) => {
        const socket = new Duplex({ read() {}, write: (_chunk, _encoding, done) => done() });
        const dial = (address: string) => {
            dialled.push(address);
            // As net does when connect() itself fails: the socket is destroyed then and there.
            if (outcome === "fails at once")
                socket.destroy(new Error(`connect EHOSTUNREACH ${address}:${opts.port}`));
        };
        const host = String(opts.host);
        // Without a lookup option, net would look the host name up itself.
        if (opts.lookup === undefined) dial(host);
        else opts.lookup(host, {}, (_err, address) => dial(String(address)));
        return socket;
    };
    return { connect, dialled };
}

describe("the HTTP transport", () => {
    it("rejects, and keeps the process up, when the pinned connection fails at once", async () => {
        for (const url of ["https://hooks.example.com/a", "http://hooks.example.com/a"]) {
            const { connect } = fakeConnect("fails at once");
            await expect(httpTransport(request(url), PINNED, 2_000, connect)).rejects.toThrow(
                /^connect EHOSTUNREACH fe80::1:/,
            );
        }
    });

    it("connects to the checked address, never to a fresh lookup of the host name", async () => {
        const { connect, dialled } = fakeConnect("fails at once");
        const r = httpTransport(request("https://pin-test.invalid/a"), PINNED, 2_000, connect);
        await expect(r).rejects.toThrow(/fe80::1/);
        expect(dialled).toEqual(["fe80::1"]);
    });

    it("gives up when the connection never answers", async () => {
        const { connect, dialled } = fakeConnect("never answers");
        const r = httpTransport(request("https://hooks.example.com/a"), PINNED, 50, connect);
        await expect(r).rejects.toThrow("timed out");
        expect(dialled).toEqual(["fe80::1"]);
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
        // The operator allowed this host, so its link-local answer passes the checks.
        const lookups: string[] = [];
        const { connect, dialled } = fakeConnect("fails at once");
        const net: NetDeps = {
            resolve: async (host) => {
                lookups.push(host);
                return [PINNED];
            },
            transport: (req, to, timeoutMs) => httpTransport(req, to, timeoutMs, connect),
        };
        for (const url of ["https://hooks.internal/a", "http://hooks.internal/a"])
            await expect(
                send(request(url), net, {
                    privateHosts: ["hooks.internal"],
                    followRedirects: false,
                }),
            ).rejects.toThrow(/^request to hooks\.internal failed: connect EHOSTUNREACH fe80::1:/);
        expect(lookups).toEqual(["hooks.internal", "hooks.internal"]);
        expect(dialled).toEqual(["fe80::1", "fe80::1"]);
    });
});
