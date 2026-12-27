import { describe, it, type TestContext } from "node:test";
import { strict as assert } from "node:assert";
import { once } from "node:events";
import * as http from "node:http";
import * as http2 from "node:http2";
import * as https from "node:https";
import type { AddressInfo } from "node:net";
import type { Duplex } from "node:stream";
import { text } from "node:stream/consumers";
import * as tls from "node:tls";

import { NLcURLSession } from "../../src/core/session.js";
import type { NLcURLSessionConfig } from "../../src/core/request.js";
import { WebSocketClient } from "../../src/ws/client.js";
import { computeAcceptKey } from "../../src/ws/frame.js";
import { createSelfSignedCert } from "../helpers/self-signed.js";

const cert = createSelfSignedCert();

async function listen(t: TestContext, server: tls.Server | https.Server | http2.Http2SecureServer): Promise<number> {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  return (server.address() as AddressInfo).port;
}

/** Create a TLS server that answers HTTP/1.1 requests and does not support ALPN. */
function createServerWithoutAlpn(): tls.Server {
  const handler = http.createServer((req, res) => void res.end(req.httpVersion));
  return tls.createServer(cert, (peer) => void handler.emit("connection", peer));
}

/** Start a server that offers h2 and http/1.1 and answers with the version of the request. It also accepts WebSocket upgrades. */
function startServer(t: TestContext): Promise<number> {
  const server = http2.createSecureServer({ ...cert, allowHTTP1: true }, (req, res) => void res.end(req.httpVersion));
  server.on("upgrade", (req: http2.Http2ServerRequest, socket: Duplex) => {
    t.after(() => socket.destroy());
    socket.on("error", () => {});
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: ${computeAcceptKey(req.headers["sec-websocket-key"] as string)}\r\n\r\n`);
  });
  return listen(t, server);
}

function createSession(t: TestContext, config: NLcURLSessionConfig): NLcURLSession {
  const session = new NLcURLSession({ insecure: true, dns: { httpsRR: false }, ...config });
  t.after(() => session.close());
  return session;
}

const setups: Array<[string, { impersonate?: string; stealth?: boolean }]> = [
  ["the standard engine", {}],
  ["a profile", { impersonate: "chrome136" }],
  ["stealth", { stealth: true }],
  ["stealth and a profile", { stealth: true, impersonate: "firefox138" }],
];

for (const [name, config] of setups) {
  describe(`Integration: httpVersion with ${name}`, () => {
    it("uses the requested version on each request of a session", { timeout: 2000 }, async (t) => {
      const url = `https://localhost:${await startServer(t)}/`;
      const session = createSession(t, config);
      const versions: string[] = [];
      for (const httpVersion of [undefined, "1.1", "2"] as const) versions.push((await session.get(url, { httpVersion })).text());
      assert.deepEqual(versions, ["2.0", "1.1", "2.0"]);
    });

    it("uses HTTP/2 after a request for HTTP/1.1", { timeout: 2000 }, async (t) => {
      const url = `https://localhost:${await startServer(t)}/`;
      const session = createSession(t, config);
      const versions: string[] = [];
      for (const httpVersion of ["1.1", "2"] as const) versions.push((await session.get(url, { httpVersion })).text());
      assert.deepEqual(versions, ["1.1", "2.0"]);
    });

    for (const [kind, createServer] of [
      ["only offers HTTP/1.1", () => https.createServer(cert, (req, res) => void res.end(req.httpVersion))],
      ["does not support ALPN", createServerWithoutAlpn],
    ] as const) {
      it(`uses one HTTP/1.1 connection for requests for HTTP/2 when the server ${kind}`, { timeout: 2000 }, async (t) => {
        const server = createServer();
        let connections = 0;
        server.on("connection", () => connections++);
        const url = `https://localhost:${await listen(t, server)}/`;
        const session = createSession(t, config);
        const versions: string[] = [];
        for (let i = 0; i < 3; i++) versions.push((await session.get(url, { httpVersion: "2" })).text());
        assert.deepEqual([versions, connections], [["1.1", "1.1", "1.1"], 1]);
      });
    }

    it("rejects HTTP/1.1 without a retry when the server only offers HTTP/2", { timeout: 2000 }, async (t) => {
      const session = createSession(t, { ...config, retry: { count: 2, delay: 1, jitter: 0 } });
      const server = http2.createSecureServer(cert);
      let connections = 0;
      server.on("connection", () => connections++);
      const host = `localhost:${await listen(t, server)}`;
      await assert.rejects(session.get(`https://${host}/`, { httpVersion: "1.1" }), { name: "ProtocolError", message: `HTTP/1.1 was requested, but ${host} does not support it` });
      assert.equal(connections, 1);
    });

    it("opens a wss:// connection to a server that also offers h2", { timeout: 2000 }, async (t) => {
      const client = new WebSocketClient(`wss://localhost:${await startServer(t)}/`, { insecure: true, timeout: 1000, ...config });
      await once(client, "open");
      assert.equal(client.state, "open");
    });
  });
}

describe("Integration: connections at the limit per origin", () => {
  it("keeps an open HTTP/2 stream while six HTTP/1.1 requests run", { timeout: 2000 }, async (t) => {
    const streamed: http2.Http2ServerResponse[] = [];
    let open = 0;
    let mostOpen = 0;
    const server = http2.createSecureServer({ ...cert, allowHTTP1: true }, (req, res) => {
      if (req.url === "/stream") {
        streamed.push(res);
        res.write("first ");
      } else {
        setTimeout(() => res.end("ok"), 20);
      }
    });
    server.on("connection", (socket) => {
      mostOpen = Math.max(mostOpen, ++open);
      socket.on("close", () => open--);
    });
    const url = `https://localhost:${await listen(t, server)}`;
    const session = createSession(t, {});

    const { body } = await session.get(`${url}/stream`, { httpVersion: "2", stream: true });
    const answers = await Promise.all(Array.from({ length: 6 }, () => session.get(url, { httpVersion: "1.1" })));
    assert.deepEqual(
      answers.map((answer) => answer.text()),
      Array(6).fill("ok"),
    );
    assert.equal(mostOpen, 6);
    streamed[0]!.end("last");
    assert.equal(await text(body!), "first last");
  });
});

describe("Integration: timeout.total with the stealth engine", () => {
  it("limits the TLS handshake", { timeout: 2000 }, async (t) => {
    const { createServer } = await import("node:net");
    const server = createServer((peer) => peer.on("error", () => {}).resume());
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    t.after(() => server.close());
    const session = createSession(t, { stealth: true });
    await assert.rejects(session.get(`https://localhost:${(server.address() as AddressInfo).port}/`, { timeout: { total: 100 } }), { message: "TLS handshake timed out" });
  });
});
