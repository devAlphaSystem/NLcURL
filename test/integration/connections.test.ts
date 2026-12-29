/**
 * Integration tests for the life of a connection: when a request gets one, when it is free again, and when it closes.
 */
import { describe, it, type TestContext } from "node:test";
import { strict as assert } from "node:assert";
import { execFile } from "node:child_process";
import { createHash, generateKeyPairSync, X509Certificate } from "node:crypto";
import * as diagnosticsChannel from "node:diagnostics_channel";
import { getEventListeners, once } from "node:events";
import * as http from "node:http";
import * as http2 from "node:http2";
import * as https from "node:https";
import * as net from "node:net";
import type { AddressInfo } from "node:net";
import { Readable } from "node:stream";
import { text } from "node:stream/consumers";
import { finished } from "node:stream/promises";
import * as tls from "node:tls";
import { promisify } from "node:util";
import { brotliCompressSync } from "node:zlib";

import { NLcURLSession } from "../../src/core/session.js";
import type { NLcURLRequest, NLcURLSessionConfig } from "../../src/core/request.js";
import type { NLcURLResponse } from "../../src/core/response.js";
import { ProtocolNegotiator } from "../../src/http/negotiator.js";
import { buildGoawayFrame, buildHeadersFrame, buildRstStreamFrame, buildSettingsFrame } from "../../src/http/h2/frames.js";
import { DoHResolver } from "../../src/dns/doh-resolver.js";
import { HTTPSRRResolver } from "../../src/dns/https-rr.js";
import { httpProxyConnect } from "../../src/proxy/http-proxy.js";
import { SSEClient } from "../../src/sse/client.js";
import { createCertificate, createCrl, createSelfSignedCert, der, tlsCredentials } from "../helpers/self-signed.js";

type Protocol = "http" | "https" | "h2";
type Handler = (req: http.IncomingMessage, res: http.ServerResponse) => void;

const cert = createSelfSignedCert();

/** Start a local server that records its requests and connections, and a session that uses it as its base URL. */
async function setup(t: TestContext, protocol: Protocol, handler: Handler, config: NLcURLSessionConfig = {}, options: https.ServerOptions = cert) {
  const sockets = new Set<net.Socket>();
  const stats = { requests: [] as string[], connections: 0, mostOpen: 0 };
  const listener: Handler = (req, res) => {
    stats.requests.push(req.url!);
    handler(req, res);
  };
  const server = protocol === "http" ? http.createServer(listener) : protocol === "https" ? https.createServer(options, listener) : http2.createSecureServer(options as http2.SecureServerOptions, listener as never);
  server.on("connection", (socket: net.Socket) => {
    stats.connections++;
    sockets.add(socket);
    stats.mostOpen = Math.max(stats.mostOpen, sockets.size);
    socket.on("error", () => {});
    socket.on("close", () => sockets.delete(socket));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const base = `${protocol === "http" ? "http" : "https"}://127.0.0.1:${(server.address() as AddressInfo).port}/`;
  const session = new NLcURLSession({ baseURL: base, insecure: true, dns: { httpsRR: false }, ...config });
  t.after(() => {
    session.close();
    for (const socket of sockets) socket.destroy();
    server.close();
  });
  return { session, base, stats, sockets };
}

/** Wait until the condition holds. The timeout of the test limits the wait. */
async function until(condition: () => boolean): Promise<void> {
  while (!condition()) await new Promise((resolve) => setTimeout(resolve, 5));
}

const nextTurn = () => new Promise<void>((resolve) => setImmediate(resolve));

/** Return whether a promise is still open after the work of this turn. */
async function isPending(promise: Promise<unknown>): Promise<boolean> {
  let settled = false;
  const settle = () => void (settled = true);
  promise.then(settle, settle);
  await nextTurn();
  return !settled;
}

/** Let the test move timeouts and the date by hand. The network and setImmediate stay real. */
function mockClock(t: TestContext): void {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: Date.now() });
}

const parallel = <T>(count: number, run: (index: number) => Promise<T>) => Promise.all(Array.from({ length: count }, (_, index) => run(index)));

describe("Integration: connection of a streamed HTTP/1.1 body", () => {
  for (const protocol of ["http", "https"] as const) {
    it(`is not used by the next request over ${protocol} before the body has ended`, { timeout: 5000 }, async (t) => {
      const { session, stats } = await setup(t, protocol, (req, res) => {
        if (req.url !== "/a") return void res.end("body of b");
        res.writeHead(200, { "content-length": "10" });
        res.write("01234");
        setTimeout(() => res.end("56789"), 100);
      });
      const a = await session.get("a", { stream: true });
      const b = await session.get("b");
      assert.equal(b.text(), "body of b");
      assert.equal(await text(a.body!), "0123456789");
      await session.get("c");
      assert.equal(stats.connections, 2);
    });
  }

  it("delivers the whole body over https with Connection: close", { timeout: 5000 }, async (t) => {
    const content = "0123456789".repeat(200_000);
    const { session, sockets } = await setup(t, "https", (_req, res) => {
      res.writeHead(200, { connection: "close" });
      res.end(content);
    });
    const { body } = await session.get("", { stream: true });
    assert.ok((await text(body!)) === content);
    await until(() => sockets.size === 0);
  });

  it("is free when the body has arrived, also if nobody reads it", { timeout: 5000 }, async (t) => {
    const { session, stats } = await setup(t, "http", (_req, res) => void res.end("ok"));
    const responses: NLcURLResponse[] = [];
    for (let i = 0; i < 10; i++) responses.push(await session.get("", { stream: true }));
    assert.equal((await parallel(10, (i) => text(responses[i]!.body!))).join(), Array(10).fill("ok").join());
    assert.ok(stats.mostOpen <= 6);
  });
});

describe("Integration: requests above the connection limit", () => {
  for (const protocol of ["http", "https", "h2"] as const) {
    it(`all succeed over ${protocol} from a cold start`, { timeout: 10_000 }, async (t) => {
      const { session, stats } = await setup(t, protocol, (req, res) => void setTimeout(() => res.end(req.url), 50));
      const answers = await parallel(30, async (i) => (await session.get(`${i}`)).text());
      assert.deepEqual(
        answers,
        answers.map((_, i) => `/${i}`),
      );
      assert.equal(stats.mostOpen, 6);
      assert.equal(stats.connections, 6);
    });
  }

  it("count the wait toward the timeout, and end on abort and on close", { timeout: 5000 }, async (t) => {
    const held: http.ServerResponse[] = [];
    const arrival = Promise.withResolvers<void>();
    const { session, stats } = await setup(t, "http", (req, res) => {
      if (req.url === "/held") held.push(res);
      else arrival.resolve();
    });
    const holding = parallel(6, () => session.get("held"));
    await until(() => held.length === 6);
    mockClock(t);

    const numeric = assert.rejects(session.get("late", { timeout: 50 }), { name: "TimeoutError", message: "Timed out while waiting for a free connection" });
    const total = assert.rejects(session.get("late", { timeout: { total: 50 } }), { name: "TimeoutError", phase: "total" });
    const controller = new AbortController();
    const aborted = assert.rejects(session.get("late", { signal: controller.signal }), { name: "AbortError" });
    await nextTurn();
    t.mock.timers.tick(49);
    assert.deepEqual(await Promise.all([numeric, total, aborted].map(isPending)), [true, true, true]);
    t.mock.timers.tick(1);
    await Promise.all([numeric, total]);
    assert.equal(await isPending(aborted), true);
    controller.abort();
    await aborted;

    const silentLate = assert.rejects(session.get("silent", { timeout: 500 }), { name: "TimeoutError", message: "Response timed out" });
    await nextTurn();
    t.mock.timers.tick(300);
    for (const res of held) res.end();
    await holding;
    await arrival.promise;
    t.mock.timers.tick(199);
    assert.equal(await isPending(silentLate), true);
    t.mock.timers.tick(1);
    await silentLate;
    t.mock.timers.reset();

    const silent = parallel(6, () => assert.rejects(session.get("silent"), { name: "HTTPError" }));
    await until(() => stats.requests.length === 13);
    const waiting = assert.rejects(session.get("late"), { code: "ERR_SESSION_CLOSED" });
    session.close();
    await Promise.all([silent, waiting]);
    assert.ok(!stats.requests.includes("/late"));
  });

  const ways: Array<[string, Protocol, Partial<NLcURLRequest>, RegExp]> = [
    ["connect error", "http", { url: "http://127.0.0.1:1/" }, /ECONNREFUSED/],
    ["proxy error", "http", { proxy: "http://127.0.0.1:1" }, /Proxy connection failed/],
    ["TLS error", "https", { insecure: false }, /self-signed/],
    ["refused HTTP version", "h2", { httpVersion: "1.1" }, /does not support it/],
    ["timeout", "https", { timeout: 100 }, /timed out/i],
    ["timeout of a streamed body", "https", { url: "endless", stream: true, timeout: 100 }, /timed out/i],
  ];
  for (const [name, protocol, options, message] of ways) {
    it(`get a place again after a ${name}`, { timeout: 10_000 }, async (t) => {
      const { session } = await setup(t, protocol, (req, res) => {
        if (req.url === "/ok") res.end("ok");
        else if (req.url === "/endless") res.write("start");
      });
      await parallel(12, () =>
        assert.rejects(async () => {
          const { body } = await session.request({ url: "silent", ...options });
          if (body) await text(body);
        }, message),
      );
      assert.equal((await session.get("ok")).text(), "ok");
    });
  }

  for (const protocol of ["http", "https", "h2"] as const) {
    it(`get a place again after an abort or a destroyed body over ${protocol}`, { timeout: 5000 }, async (t) => {
      let cancelled = 0;
      const { session, stats } = await setup(t, protocol, (req, res) => {
        if (req.url === "/ok") return void res.end("ok");
        res.on("close", () => cancelled++);
        if (req.url === "/endless") res.write("start");
      });
      const controller = new AbortController();
      const { signal } = controller;
      const aborted = [...Array(3)].map(() => assert.rejects(session.get("silent", { signal }), { name: "AbortError" }));
      const streams = await parallel(3, () => session.get("endless", { stream: true, signal }));
      await until(() => stats.requests.length === 6);
      const next = parallel(6, () => session.get("ok"));
      controller.abort();
      await Promise.all(aborted);
      for (const { body } of streams) await assert.rejects(text(body!), { name: "AbortError" });
      assert.equal((await next).map((response) => response.text()).join(""), "ok".repeat(6));

      const destroyed = await parallel(6, () => session.get("endless", { stream: true }));
      for (const { body } of destroyed) body!.destroy();
      assert.equal((await session.get("ok")).text(), "ok");
      await until(() => cancelled === 12);
    });
  }

  for (const scheme of ["http", "https", "socks4", "socks5"]) {
    it(`get a place again after an abort during the handshake with a silent ${scheme} proxy`, { timeout: 5000 }, async (t) => {
      const { session } = await setup(t, "http", (_req, res) => void res.writeHead(200, { connection: "close" }).end("ok"));
      const tunnels = new Set<net.Socket>();
      const silent = net.createServer((socket) => {
        tunnels.add(socket);
        socket.on("error", () => {});
        socket.on("close", () => tunnels.delete(socket));
        socket.resume();
      });
      silent.listen(0, "127.0.0.1");
      await once(silent, "listening");
      t.after(() => {
        for (const socket of tunnels) socket.destroy();
        silent.close();
      });
      const proxy = `${scheme}://127.0.0.1:${(silent.address() as AddressInfo).port}`;
      const controller = new AbortController();
      const aborted = parallel(6, () => assert.rejects(session.get("", { proxy, signal: controller.signal }), { name: "AbortError" }));
      await until(() => tunnels.size === 6);
      controller.abort();
      await aborted;
      assert.equal((await session.get("")).text(), "ok");
      await until(() => tunnels.size === 0);

      const pending = assert.rejects(session.get("", { proxy }), { code: "ERR_SESSION_CLOSED" });
      await until(() => tunnels.size === 1);
      session.close();
      await pending;
      await until(() => tunnels.size === 0);
    });
  }

  const digest: NLcURLSessionConfig = { auth: { type: "digest", username: "u", password: "p" } };
  const dropped: Array<[string, number, http.OutgoingHttpHeaders, NLcURLSessionConfig]> = [
    ["a digest challenge", 401, { "www-authenticate": 'Digest realm="r", nonce="n", qop="auth"' }, digest],
    ["a response that is tried again", 503, {}, { retry: { count: 1, delay: 1, jitter: 0 } }],
    ["a followed redirect", 302, { location: "/final" }, {}],
  ];
  for (const [name, status, headers, config] of dropped) {
    it(`do not wait for the endless body of ${name}`, { timeout: 5000 }, async (t) => {
      let visits = 0;
      const { session } = await setup(
        t,
        "https",
        (_req, res) => {
          if (++visits > 6) return void res.end("final");
          res.writeHead(status, headers);
          res.write("start");
        },
        config,
      );
      const bodies = await parallel(6, async () => text((await session.get("", { stream: true })).body!));
      assert.deepEqual(bodies, Array(6).fill("final"));
    });
  }

  it("do not wait for the endless body of a response that throws", { timeout: 5000 }, async (t) => {
    const { session } = await setup(t, "http", (req, res) => {
      if (req.url === "/ok") return void res.end("ok");
      res.writeHead(500);
      res.write("start");
    });
    await parallel(6, () => assert.rejects(session.get("", { stream: true, throwOnError: true }), { name: "HTTPError" }));
    assert.equal((await session.get("ok")).text(), "ok");
  });

  it("do not fail when another request on their HTTP/2 connection times out", { timeout: 5000 }, async (t) => {
    const { session, stats } = await setup(t, "h2", (req, res) => {
      if (req.url !== "/silent") setTimeout(() => res.end("ok"), req.url === "/slow" ? 200 : 0);
    });
    await session.get("");
    const slow = session.get("slow");
    await assert.rejects(session.get("silent", { timeout: 50 }), { name: "TimeoutError" });
    await session.get("");
    assert.equal(stats.connections, 2);
    assert.equal((await slow).text(), "ok");
  });
});

describe("Integration: an HTTP/2 request whose neighbor fails", () => {
  const failures: Array<[string, (res: http.ServerResponse) => void, object]> = [
    ["is cancelled by the server", (res) => void (res as unknown as http2.Http2ServerResponse).stream.close(http2.constants.NGHTTP2_CANCEL), { name: "ProtocolError", errorCode: 8 }],
    ["has a corrupt gzip body", (res) => void res.writeHead(200, { "content-encoding": "gzip" }).end("bad gzip"), { code: "Z_DATA_ERROR" }],
  ];
  for (const [name, fail, error] of failures) {
    it(`finishes on the same connection when the other stream ${name}`, { timeout: 5000 }, async (t) => {
      const held = Promise.withResolvers<http.ServerResponse>();
      const { session, stats } = await setup(t, "h2", (req, res) => {
        if (req.url === "/held") held.resolve(res);
        else if (req.url === "/failing") fail(res);
        else res.end();
      });
      await session.get("");
      const sibling = session.get("held");
      const response = await held.promise;
      await assert.rejects(session.get("failing"), error);
      response.end("body of the sibling");
      assert.equal((await sibling).text(), "body of the sibling");
      assert.deepEqual([stats.requests, stats.connections], [["/", "/held", "/failing"], 1]);
    });
  }
});

describe("Integration: an HTTP/2 connection that gets GOAWAY", () => {
  it("finishes its transfers above the window size, takes no new request, and then closes", { timeout: 5000 }, async (t) => {
    const chunks = Array.from({ length: 200 }, (_, i) => Buffer.alloc(100_000, `${i},`));
    const content = Buffer.concat(chunks);
    const clients: net.Socket[] = [];
    const onClient = (message: unknown) => void clients.push((message as { socket: net.Socket }).socket);
    diagnosticsChannel.subscribe("net.client.socket", onClient);
    t.after(() => diagnosticsChannel.unsubscribe("net.client.socket", onClient));
    let download!: http.ServerResponse;
    const { session, stats } = await setup(t, "h2", (req, res) => {
      if (req.url === "/ok") return void res.end("ok");
      if (req.url === "/download") return void (download = res);
      let received = 0;
      req.once("data", () => {
        (req as unknown as http2.Http2ServerRequest).stream.session!.goaway();
        Readable.from(chunks).pipe(download);
      });
      req.on("data", (chunk: Buffer) => (received += chunk.length));
      req.on("end", () => res.end(`${received}`));
    });
    await session.get("ok");
    const downloaded = session.get("download");
    const uploaded = await session.post("upload", content.subarray(0, 1_000_000));
    assert.equal(uploaded.text(), "1000000");
    await session.get("ok");
    assert.equal(stats.connections, 2);
    assert.ok((await downloaded).rawBody.equals(content));
    await until(() => clients[0]!.destroyed);
    assert.deepEqual([stats.requests.length, clients.length, clients[1]!.destroyed], [4, 2, false]);
  });
});

describe("Integration: a request that an HTTP/2 server ends without an answer and without an error", () => {
  /** Send a request after a first one. The server reads it, ends it in the given way, and would answer it the second time. */
  async function send(t: TestContext, method: "GET" | "POST" | "PATCH" | "PUT", end: (stream: http2.ServerHttp2Stream) => void, config: NLcURLSessionConfig = {}) {
    let ended = false;
    const handler: Handler = (req, res) => {
      req.resume().on("end", () => {
        if (req.url !== "/record" || ended) return void res.end("ok");
        ended = true;
        end((req as unknown as http2.Http2ServerRequest).stream);
      });
    };
    const { session, stats } = await setup(t, "h2", handler, config);
    await session.get("");
    const answer = session.request({ url: "record", method, body: method === "GET" ? undefined : "example" });
    return { answer, deliveries: () => stats.requests.filter((url) => url === "/record").length };
  }
  const reset = (stream: http2.ServerHttp2Stream) => stream.close(http2.constants.NGHTTP2_NO_ERROR);

  for (const method of ["POST", "PATCH"] as const) {
    it(`sends a ${method} only once after a reset, because the server may have processed it`, { timeout: 5000 }, async (t) => {
      const { answer, deliveries } = await send(t, method, reset, { retry: { count: 1, delay: 1, jitter: 0, retryOn: () => false } });
      await assert.rejects(answer, { name: "ProtocolError", code: "ERR_PROTOCOL", errorCode: 0 });
      assert.equal(deliveries(), 1);
    });
  }

  for (const method of ["GET", "PUT"] as const) {
    it(`sends a ${method} again after a reset, because it is idempotent`, { timeout: 5000 }, async (t) => {
      const { answer, deliveries } = await send(t, method, reset);
      assert.deepEqual([(await answer).text(), deliveries()], ["ok", 2]);
    });
  }

  it("sends a POST again when GOAWAY says that the server did not process it", { timeout: 5000 }, async (t) => {
    const { answer, deliveries } = await send(t, "POST", (stream) => stream.session!.goaway(http2.constants.NGHTTP2_NO_ERROR, stream.id! - 2));
    assert.deepEqual([(await answer).text(), deliveries()], ["ok", 2]);
  });
});

describe("Integration: a request whose options are getters of a class", () => {
  it("is sent with the values of the getters", { timeout: 5000 }, async (t) => {
    const methods: string[] = [];
    const { session, base } = await setup(t, "http", (req, res) => {
      methods.push(`${req.method} ${req.headers["authorization"]}`);
      res.end();
    });
    const seen: unknown[] = [];
    session.onRequest((req) => {
      seen.push(req.timeout);
      return req;
    });
    class Limits {
      get response() {
        return 5000;
      }
    }
    class Head implements NLcURLRequest {
      readonly timeout = new Limits();
      readonly url = base;
      get method() {
        return "HEAD" as const;
      }
      get auth() {
        return { type: "bearer" as const, token: "token" };
      }
    }
    await session.request(new Head());
    assert.deepEqual([methods, seen], [["HEAD Bearer token"], [{ response: 5000 }]]);
  });

  it("reads each query parameter once, also when the parameters are an iterable object", { timeout: 5000 }, async (t) => {
    const urls: unknown[] = [];
    const { session, base } = await setup(t, "http", (req, res) => {
      urls.push(req.url);
      res.end();
    });
    const seen: unknown[] = [];
    session.onRequest((req) => {
      seen.push(req.params?.["q"]);
      return req;
    });
    let reads = 0;
    const query = {
      get q() {
        return ++reads === 1 ? "A" : "B";
      },
      [Symbol.iterator]() {
        return Object.entries(this)[Symbol.iterator]();
      },
    };
    await session.get(base, { params: query });
    assert.deepEqual([urls, seen, reads], [["/?q=A"], ["A"], 1]);
  });
});

describe("Integration: options that the caller changes right after the call", () => {
  for (const [name, limit, onSession] of [
    ["without a rate limit", false, false],
    ["with a rate limit", true, false],
    ["when they belong to the session", false, true],
    ["when they belong to the session, with a rate limit", true, true],
  ] as const) {
    it(`have no effect on the request ${name}`, { timeout: 5000 }, async (t) => {
      const spki = new X509Certificate(cert.cert).publicKey.export({ type: "spki", format: "der" });
      const pins = [`sha256//${createHash("sha256").update(spki).digest("base64")}`];
      const options = { tls: { pinnedPublicKey: pins } };
      const { session, stats } = await setup(t, "https", (_req, res) => void res.end("ok"), onSession ? options : {});
      if (limit) session.setRateLimit({ maxRequests: 10, windowMs: 1000 });
      const answer = session.get("", onSession ? {} : options);
      pins[0] = `sha256//${Buffer.alloc(32).toString("base64")}`;
      assert.equal((await answer).text(), "ok");
      await assert.rejects(session.get("", onSession ? {} : options), { name: "TLSError" });
      assert.equal(stats.requests.length, 1);
    });
  }
});

describe("Integration: a request object that the caller uses again with a rate limit", () => {
  it("is sent each time with the values that it had at the call", { timeout: 5000 }, async (t) => {
    const seen: string[] = [];
    const { session, base } = await setup(t, "http", (req, res) => {
      seen.push(`${req.url} ${req.headers["x-id"]} ${req.headers["authorization"]}`);
      res.end();
    });
    session.setRateLimit({ maxRequests: 10, windowMs: 1000 });
    const headers: Record<string, string> = {};
    const auth = { type: "bearer" as const, token: "" };
    const request: NLcURLRequest = { url: "", headers, auth };
    await parallel(3, (i) => {
      request.url = `${base}${i}`;
      headers["x-id"] = `${i}`;
      auth.token = `token${i}`;
      return session.request(request);
    });
    assert.deepEqual(seen.sort(), ["/0 0 Bearer token0", "/1 1 Bearer token1", "/2 2 Bearer token2"]);
  });

  it("shows the interceptors the params and the timeout that it had at the call", { timeout: 5000 }, async (t) => {
    const { session, base } = await setup(t, "http", (_req, res) => void res.end());
    session.setRateLimit({ maxRequests: 10, windowMs: 1000 });
    const seen: unknown[] = [];
    session.onRequest((req) => {
      seen.push([req.url, req.params, req.timeout]);
      return req;
    });
    const params = { q: "a" };
    const timeout = { response: 5000 };
    const answer = session.get(base, { params, timeout });
    params.q = "b";
    timeout.response = -1;
    await answer;
    assert.deepEqual(seen, [[`${base}?q=a`, { q: "a" }, { response: 5000 }]]);
  });

  it("does not skip the certificate check when the caller sets insecure after the call", { timeout: 5000 }, async (t) => {
    const { session, base, stats } = await setup(t, "https", (_req, res) => void res.end());
    session.setRateLimit({ maxRequests: 10, windowMs: 1000 });
    const request: NLcURLRequest = { url: base, insecure: false };
    const answer = session.request(request);
    request.insecure = true;
    await assert.rejects(answer, { name: "TLSError" });
    assert.deepEqual(stats.requests, []);
  });
});

describe("Integration: requests above the stream limit of an HTTP/2 server", () => {
  /** Start a server that allows the given number of streams after a first request, and answers all but "silent". */
  async function limited(t: TestContext, maxConcurrentStreams: number) {
    let peer!: http2.ServerHttp2Session;
    const arrival = Promise.withResolvers<void>();
    const { session, stats, sockets } = await setup(t, "h2", (req, res) => {
      peer = (req as unknown as http2.Http2ServerRequest).stream.session as http2.ServerHttp2Session;
      if (req.url!.startsWith("/silent")) arrival.resolve();
      else res.end("ok");
    });
    const allow = (count: number) => new Promise<void>((resolve) => peer.settings({ maxConcurrentStreams: count }, () => resolve()));
    await session.get("");
    await allow(maxConcurrentStreams);
    return { session, stats, sockets, allow, peer, silentArrival: arrival.promise };
  }

  it("all succeed from a cold start", { timeout: 5000 }, async (t) => {
    const server = http2.createSecureServer({ ...cert, settings: { maxConcurrentStreams: 3 } }, (_req, res) => void setTimeout(() => res.end("ok"), 10));
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const session = new NLcURLSession({ insecure: true, dns: { httpsRR: false } });
    t.after(() => {
      session.close();
      server.close();
    });
    const answers = await parallel(30, async () => (await session.get(`https://localhost:${(server.address() as AddressInfo).port}/`)).text());
    assert.deepEqual(answers, Array(30).fill("ok"));
  });

  it("end with their timeout or signal and are not sent, and the others start when the limit rises", { timeout: 5000 }, async (t) => {
    const { session, stats, allow } = await limited(t, 0);
    mockClock(t);
    const numeric = assert.rejects(session.get("late", { timeout: 400 }), { name: "TimeoutError" });
    const total = assert.rejects(session.get("late", { stream: true, timeout: { total: 100 } }), { name: "TimeoutError", phase: "total" });
    const controller = new AbortController();
    const aborted = assert.rejects(session.get("late", { signal: controller.signal }), { name: "AbortError" });
    const others = parallel(3, (i) => session.get(`${i}`));
    await nextTurn();
    t.mock.timers.tick(99);
    assert.equal(await isPending(total), true);
    t.mock.timers.tick(1);
    await total;
    controller.abort();
    await aborted;
    t.mock.timers.tick(299);
    assert.equal(await isPending(numeric), true);
    t.mock.timers.tick(1);
    await numeric;
    t.mock.timers.reset();
    assert.deepEqual(stats.requests, ["/"]);
    await allow(1);
    await others;
    assert.deepEqual([stats.requests, stats.connections], [["/", "/0", "/1", "/2"], 1]);
  });

  it("count the wait toward the timeout of the response", { timeout: 5000 }, async (t) => {
    const { session, allow, silentArrival } = await limited(t, 0);
    mockClock(t);
    const silent = assert.rejects(session.get("silent", { timeout: 500 }), { name: "TimeoutError", message: "HTTP/2 request timed out" });
    await nextTurn();
    t.mock.timers.tick(300);
    await allow(1);
    await silentArrival;
    t.mock.timers.tick(199);
    assert.equal(await isPending(silent), true);
    t.mock.timers.tick(1);
    await silent;
  });

  const endings: Array<[string, (peer: http2.ServerHttp2Session, socket: net.Socket) => void, Partial<NLcURLRequest>]> = [
    ["closes", (_peer, socket) => socket.destroy(), {}],
    ["gets GOAWAY while a stream is open", (peer) => peer.goaway(), {}],
    ["is retired after a timeout while a stream is open", () => {}, { timeout: 100 }],
  ];
  for (const [name, end, options] of endings) {
    it(`move to another connection when theirs ${name}`, { timeout: 5000 }, async (t) => {
      const { session, stats, sockets, peer } = await limited(t, 2);
      const open = [session.get("silent"), session.get("silent", options)];
      for (const request of open) request.catch(() => {});
      await until(() => stats.requests.length === 3);
      const waiting = parallel(3, () => session.get("ok"));
      await new Promise((resolve) => setTimeout(resolve, 20));
      assert.equal(stats.requests.length, 3);
      end(peer, [...sockets][0]!);
      assert.equal((await waiting).map((response) => response.text()).join(), "ok,ok,ok");
      assert.ok(stats.connections > 1 && stats.mostOpen <= 6);
    });
  }

  it("move to another connection when a stream ends together with the connection", { timeout: 5000 }, async (t) => {
    const peers: tls.TLSSocket[] = [];
    const server = tls.createServer({ ...cert, ALPNProtocols: ["h2"] }, (peer) => {
      peer.on("error", () => {});
      peer.write(buildSettingsFrame([{ id: 3, value: 1 }]));
      peer.once("data", () => {
        if (peers.push(peer) > 1) setTimeout(() => peer.write(buildHeadersFrame(1, Buffer.from([0x88]), true, true)), 20);
      });
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const session = new NLcURLSession({ baseURL: `https://localhost:${(server.address() as AddressInfo).port}/`, insecure: true, dns: { httpsRR: false } });
    t.after(() => {
      session.close();
      for (const peer of peers) peer.destroy();
      server.close();
    });
    const reset = assert.rejects(session.get(""), { name: "ProtocolError", errorCode: 8 });
    await until(() => peers.length === 1);
    const waiting = session.get("");
    await new Promise((resolve) => setTimeout(resolve, 20));
    peers[0]!.write(Buffer.concat([buildRstStreamFrame(1, 8), buildGoawayFrame(1, 0)]));
    await reset;
    assert.equal((await waiting).status, 200);
    assert.equal(peers.length, 2);
  });

  it("are rejected and not sent when the session closes", { timeout: 5000 }, async (t) => {
    const { session, stats } = await limited(t, 0);
    const waiting = assert.rejects(session.get("late"), { code: "ERR_SESSION_CLOSED" });
    session.close();
    await waiting;
    assert.deepEqual(stats.requests, ["/"]);
  });
});

describe("Integration: connections of a closed session", () => {
  for (const protocol of ["http", "https"] as const) {
    it(`settle their requests and close over ${protocol}`, { timeout: 5000 }, async (t) => {
      const { session, stats, sockets } = await setup(t, protocol, (req, res) => {
        if (req.url === "/idle") res.end();
        else if (req.url === "/stream") res.write("start");
      });
      const { body } = await session.get("stream", { stream: true });
      const silent = assert.rejects(session.get("silent"), { name: "HTTPError" });
      await session.get("idle");
      await until(() => stats.requests.length === 3);
      session.close();
      await silent;
      await assert.rejects(text(body!), { name: "HTTPError" });
      await until(() => sockets.size === 0);
    });
  }

  it("close at once when they open later, and nothing is sent", { timeout: 5000 }, async (t) => {
    const { session, stats, sockets } = await setup(t, "https", (_req, res) => void res.end());
    const pending = parallel(8, () => assert.rejects(session.get(""), { code: "ERR_SESSION_CLOSED" }));
    await until(() => sockets.size > 0);
    session.close();
    await pending;
    await until(() => sockets.size === 0);
    assert.deepEqual(stats.requests, []);
  });

  it("let a script with one http:// request exit", { timeout: 20_000 }, async (t) => {
    const { base } = await setup(t, "http", (_req, res) => void res.end("done"));
    const script = `const { get } = await import("./src/index.ts"); console.log((await get(${JSON.stringify(base)})).text()); const start = Date.now(); process.on("exit", () => console.log(Date.now() - start < 1000 ? "at once" : "late"));`;
    const { stdout } = await promisify(execFile)(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script]);
    assert.equal(stdout, "done\nat once\n");
  });
});

describe("Integration: a streamed body with corrupt compressed data", () => {
  it("does not end a process that has no error listener, and a later listener gets the error", { timeout: 20_000 }, async (t) => {
    const corrupt = Buffer.from("this is not gzip data");
    const h1 = await setup(t, "http", (_req, res) => void res.writeHead(200, { "content-encoding": "gzip" }).end(corrupt));
    const h2 = await setup(t, "h2", (_req, res) => void res.writeHead(200, { "content-encoding": "gzip, br" }).end(brotliCompressSync(corrupt)));
    const script = `
      const { NLcURLSession } = await import("./src/index.ts");
      const session = new NLcURLSession({ insecure: true, dns: { httpsRR: false } });
      for (const url of ${JSON.stringify([h1.base, h2.base])}) {
        const { status, httpVersion, body } = await session.get(url, { stream: true });
        if (!body.closed) await new Promise((resolve) => body.once("close", resolve));
        const stored = body.errored;
        const late = await new Promise((resolve) => body.on("error", resolve));
        console.log(status, httpVersion, stored.code, late === stored);
      }
      session.close();
      process.on("exit", () => console.log("exit"));`;
    const { stdout } = await promisify(execFile)(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], { timeout: 15_000, env: { ...process.env, NO_PROXY: "*" } });
    assert.equal(stdout, "200 HTTP/1.1 Z_DATA_ERROR true\n200 h2 Z_DATA_ERROR true\nexit\n");
  });

  it("gives the error of the outer layer to a listener on the body", { timeout: 5000 }, async (t) => {
    let release!: () => void;
    const { session } = await setup(t, "http", (_req, res) => {
      res.writeHead(200, { "content-encoding": "gzip, br" });
      res.flushHeaders();
      release = () => void res.end("this is not brotli data");
    });
    const { body } = await session.get("", { stream: true });
    const failed = once(body!, "error");
    release();
    const [err] = await failed;
    assert.equal(err.message, "Decompression failed");
    assert.match(err.code, /^ERR_/);
    assert.equal(body!.errored, err);
  });
});

describe("Integration: a redirect to another https origin", () => {
  it("gets the jar cookies of its host, but no caller cookie and no XSRF header", { timeout: 5000 }, async (t) => {
    const seen: Record<string, Array<string | string[] | undefined>> = {};
    const record = (req: http.IncomingMessage) => void (seen[req.url!] = [req.headers.cookie, req.headers["x-csrf-check"]]);
    const target = await setup(t, "https", (req, res) => {
      record(req);
      res.end();
    });
    const { session } = await setup(
      t,
      "https",
      (req, res) => {
        record(req);
        if (req.url === "/login") res.setHeader("set-cookie", "XSRF-TOKEN=token; Secure; Path=/");
        else res.writeHead(302, { location: `${target.base}target` });
        res.end();
      },
      { xsrfCookieName: "XSRF-TOKEN", xsrfHeaderName: "X-Csrf-Check" },
    );
    await session.get("login");
    await session.get("start", { headers: { cookie: "caller=1" } });
    assert.deepEqual(seen["/start"], ["caller=1; XSRF-TOKEN=token", "token"]);
    assert.deepEqual(seen["/target"], ["XSRF-TOKEN=token", undefined]);
  });
});

describe("Integration: a URL that an interceptor changes to another https host", () => {
  it("gets HSTS, the cookies and the XSRF token of the new host, and no credentials of the first one", { timeout: 5000 }, async (t) => {
    const seen: Record<string, http.IncomingHttpHeaders> = {};
    let target = "";
    const { session, base } = await setup(
      t,
      "https",
      (req, res) => {
        seen[req.url!] = req.headers;
        if (req.url === "/app/start") res.writeHead(302, { location: `${target}end` });
        res.end();
      },
      { xsrfCookieName: "XSRF-TOKEN", hsts: { preload: [{ host: "localhost" }] }, dnsFamily: 4, auth: { type: "basic", username: "a", password: "a" } },
    );
    target = base.replace("https://127.0.0.1", "http://localhost");
    const jar = session.getCookies()!;
    const store = (url: string, ...cookies: string[]) =>
      jar.setCookies(
        {},
        new URL(url),
        cookies.map((cookie) => ["set-cookie", cookie]),
      );
    store(base, "XSRF-TOKEN=of-a; Path=/", "a=1; Path=/");
    store(target, "XSRF-TOKEN=of-b=; Path=/app", "b=1; Path=/");
    await session.get("direct", { headers: { cookie: "caller=1" } });

    let visible: http.IncomingHttpHeaders = {};
    session.onRequest((req) => {
      visible = req.headers!;
      return req.url.endsWith("/start") ? { ...req, url: `${target}app/start` } : req;
    });
    await session.get("start", { headers: { cookie: "caller=1", "x-xsrf-token": "of-a", "proxy-authorization": "Basic a", "x-control": "kept" } });
    await session.get(`${target}other`);

    const picked = ({ cookie, "x-xsrf-token": xsrf, authorization, "proxy-authorization": proxy, "x-control": control }: http.IncomingHttpHeaders) => [cookie, xsrf, authorization, proxy, control];
    const basic = `Basic ${Buffer.from("a:a").toString("base64")}`;
    assert.deepEqual(picked(seen["/direct"]!), ["caller=1; XSRF-TOKEN=of-a; a=1", "of-a", basic, undefined, undefined]);
    assert.deepEqual(picked(seen["/app/start"]!), ["XSRF-TOKEN=of-b=; b=1", "of-b=", undefined, undefined, "kept"]);
    assert.deepEqual(picked(seen["/end"]!), ["b=1", undefined, undefined, undefined, "kept"]);
    assert.deepEqual(picked(seen["/other"]!), ["b=1", undefined, basic, undefined, undefined]);
    assert.deepEqual([visible["cookie"], visible["authorization"]], [undefined, undefined]);
  });

  it("uses the HSTS policy that a redirect response sets for its own target", { timeout: 5000 }, async (t) => {
    const { session, base, stats } = await setup(
      t,
      "https",
      (req, res) => {
        if (req.url === "/start") res.writeHead(302, { location: `${base.replace("https://127.0.0.1", "http://localhost")}end`, "strict-transport-security": "max-age=60" });
        res.end();
      },
      { hsts: {}, dnsFamily: 4 },
    );
    const { url } = await session.get(`${base.replace("127.0.0.1", "localhost")}start`);
    assert.equal(url, `${base.replace("127.0.0.1", "localhost")}end`);
    assert.deepEqual(stats.requests, ["/start", "/end"]);
  });
});

describe("Integration: unsafe values from auth or an interceptor", () => {
  const cases: Array<[string, Partial<NLcURLRequest>, NLcURLSessionConfig, string]> = [
    ["method", { method: "GET / HTTP/1.1\r\nX-Inj: 1\r\nX:" as "GET" }, {}, "method must be one of: GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS, QUERY"],
    ["header name", { headers: { "x inj": "1" } }, {}, 'Invalid HTTP header name: "x inj"'],
    ["bearer token", {}, { auth: { type: "bearer", token: "a\r\nX-Inj: 1" } }, 'HTTP header "authorization" contains forbidden control characters'],
  ];
  for (const protocol of ["http", "h2"] as const) {
    for (const [name, change, config, message] of cases) {
      it(`refuse the ${name} over ${protocol} before anything is sent`, { timeout: 5000 }, async (t) => {
        const { session, stats } = await setup(t, protocol, (_req, res) => void res.end(), config);
        session.onRequest((req) => ({ ...req, ...change }));
        await assert.rejects(session.get(""), { code: "ERR_VALIDATION", message });
        assert.deepEqual([stats.connections, stats.requests], [0, []]);
      });
    }
  }
});

describe("Integration: a header value above U+00FF", () => {
  const headers = { "x-v": "a\u010D\u010Ax-injected: 1" };
  for (const protocol of ["http", "h2"] as const) {
    for (const [source, config, options, added] of [
      ["session", { headers }, {}, {}],
      ["request", {}, { headers }, {}],
      ["interceptor", {}, {}, headers],
    ] as const) {
      it(`is refused in the ${source} headers over ${protocol} before anything is sent`, { timeout: 5000 }, async (t) => {
        const { session, stats } = await setup(t, protocol, (_req, res) => void res.end(), config);
        session.onRequest((req) => ({ ...req, headers: { ...req.headers, ...added } }));
        await assert.rejects(session.get("", options), { code: "ERR_VALIDATION", message: 'HTTP header "x-v" contains characters outside Latin-1' });
        assert.deepEqual([stats.connections, stats.requests], [0, []]);
      });
    }
  }
});

describe("Integration: what a request leaves behind", () => {
  for (const protocol of ["http", "https", "h2"] as const) {
    it(`is no abort listener over ${protocol}`, { timeout: 5000 }, async (t) => {
      const { session, stats } = await setup(t, protocol, (req, res) => {
        if (req.url === "/ok") res.end("ok");
      });
      const { signal } = new AbortController();
      await session.get("ok", { signal });
      await text((await session.get("ok", { signal, stream: true })).body!);
      const silent = parallel(2, () => assert.rejects(session.get("silent", { signal })));
      await until(() => stats.requests.length === 4);
      session.close();
      await silent;
      assert.equal(getEventListeners(signal, "abort").length, 0);
    });
  }

  it("is no open socket when Node.js refuses the TLS options", { timeout: 5000 }, async (t) => {
    const { session, stats, sockets } = await setup(t, "https", (_req, res) => void res.end(), { tls: { key: "bad", cert: "bad" } });
    await assert.rejects(session.get(""), /PEM/);
    await until(() => stats.connections === 1 && sockets.size === 0);
  });
});

describe("Integration: a connection that the server ends after its response", () => {
  it("is not used for the next request", { timeout: 5000 }, async (t) => {
    const { session, stats } = await setup(t, "http", (_req, res) => {
      res.socket!.end("HTTP/1.1 200 OK\r\n\r\nuntil the end");
    });
    for (let i = 0; i < 5; i++) assert.equal((await session.get("")).text(), "until the end");
    assert.equal(stats.connections, 5);
  });
});

describe("Integration: SSEClient.close", () => {
  for (const protocol of ["https", "h2"] as const) {
    it(`ends a quiet stream over ${protocol}`, { timeout: 5000 }, async (t) => {
      let ended = false;
      const { session, base } = await setup(t, protocol, (_req, res) => {
        res.on("close", () => (ended = true));
        res.write("data: hello\n\n");
      });
      const client = new SSEClient(base, {
        fetch: async (url, headers) => {
          const response = await session.get(url, { headers, stream: true });
          return { status: response.status, headers: response.headers, body: response.body! };
        },
      });
      await once(client, "event");
      client.close();
      await until(() => ended);
    });
  }
});

describe("Integration: a connection that opened with other options", () => {
  const root = createCertificate("Test Root", { ca: true });
  const address = der(0x87, Buffer.from([127, 0, 0, 1]));
  const leaf = createCertificate("leaf", { issuer: root, host: "localhost", names: [address], serial: 2 });
  const credentials = tlsCredentials(leaf);
  const pinOf = (certificate: typeof leaf) =>
    `sha256//${createHash("sha256")
      .update(certificate.keys.publicKey.export({ type: "spki", format: "der" }))
      .digest("base64")}`;
  const ca = root.cert;

  it("is not used when private addresses are blocked", { timeout: 5000 }, async (t) => {
    const { session, base, stats } = await setup(t, "http", (_req, res) => void res.end("ok"), { dnsFamily: 4 });
    const url = base.replace("127.0.0.1", "localhost");
    await session.get(url);
    await assert.rejects(session.get(url, { blockPrivateIPs: true }), { code: "ERR_BLOCKED_ADDRESS", message: 'Blocked connection to "localhost": all resolved addresses are private/reserved (SSRF protection)' });
    assert.deepEqual(stats.requests, ["/"]);
  });

  const wrongPin = pinOf(root);
  const stricter: Array<[string, NLcURLSessionConfig, Partial<NLcURLRequest>, RegExp]> = [
    ["a trusted certificate", { insecure: true }, { insecure: false }, /unable to (verify|get)/],
    ["another pin", { insecure: false, tls: { ca } }, { tls: { ca, pinnedPublicKey: wrongPin } }, /^Certificate public key pin mismatch/],
    ["a revocation list", { insecure: false, tls: { ca } }, { tls: { ca, crl: createCrl(root, [2]) } }, /certificate revoked/],
  ];
  for (const [name, config, options, message] of stricter) {
    it(`is not used when the request needs ${name}`, { timeout: 5000 }, async (t) => {
      const { session, stats } = await setup(t, "https", (_req, res) => void res.end("ok"), config, credentials);
      await session.get("first");
      await assert.rejects(session.get("second", options), { name: "TLSError", message });
      await session.get("third");
      assert.deepEqual([stats.requests, stats.connections], [["/first", "/third"], 2]);
    });
  }

  it("refuses a revoked certificate when the session has the revocation list", { timeout: 5000 }, async (t) => {
    const { session, stats } = await setup(t, "https", (_req, res) => void res.end("ok"), { insecure: false, tls: { ca, crl: createCrl(root, [2]) } }, credentials);
    await assert.rejects(session.get(""), { name: "TLSError", message: /certificate revoked/ });
    assert.deepEqual(stats.requests, []);
  });

  it("accepts a certificate that the revocation list does not name, and refuses the list with stealth", { timeout: 5000 }, async (t) => {
    const { session } = await setup(t, "https", (_req, res) => void res.end("ok"), { insecure: false, tls: { ca, crl: createCrl(root, [3]) } }, credentials);
    assert.equal((await session.get("")).text(), "ok");
    await assert.rejects(session.get("", { stealth: true }), { name: "NLcURLError", code: "ERR_VALIDATION", message: "Stealth TLS does not support certificate revocation lists" });
  });

  it("is not used for another browser profile over HTTP/2", { timeout: 5000 }, async (t) => {
    const { session, stats } = await setup(t, "h2", (req, res) => void res.end(req.headers["user-agent"]));
    const agents = [];
    for (const impersonate of ["chrome136", "firefox138", "chrome136"]) agents.push((await session.get("", { impersonate })).text());
    assert.match(agents[0]!, /Chrome\/136/);
    assert.match(agents[1]!, /Firefox\/138/);
    assert.deepEqual([agents[2], stats.connections], [agents[0], 2]);
  });

  it("gives its cached response only to requests with the same security options", { timeout: 5000 }, async (t) => {
    const validators: Array<string | undefined> = [];
    const { session } = await setup(
      t,
      "https",
      (req, res) => {
        const validator = req.headers["if-none-match"];
        const visit = validators.push(validator);
        res.writeHead(validator ? 304 : 200, { "cache-control": "max-age=60", ...(validator ? {} : { etag: `"${visit}"` }) });
        res.end(validator ? undefined : `body ${visit}`);
      },
      { insecure: false, tls: { ca }, cacheConfig: {} },
      credentials,
    );
    const pinned = { tls: { ca, pinnedPublicKey: pinOf(leaf) } };
    const body = async (options: Partial<NLcURLRequest>) => (await session.get("", options)).text();

    assert.equal(await body({ insecure: true }), "body 1");
    assert.equal((await session.get("", { cache: "only-if-cached" })).status, 504);
    assert.equal(validators.length, 1);
    assert.equal(await body({}), "body 2");
    assert.equal(await body({}), "body 2");
    assert.equal(await body(pinned), "body 3");
    assert.deepEqual([await body({ insecure: true }), await body({}), await body(pinned)], ["body 1", "body 2", "body 3"]);
    assert.deepEqual(validators, [undefined, undefined, undefined]);
    assert.equal(await body({ cache: "no-cache" }), "body 2");
    assert.deepEqual(validators.slice(3), ['"2"']);
  });

  it("does not share its client certificate or the responses for it", { timeout: 5000 }, async (t) => {
    const identities = ["A", "B"].map((name) => ({ tls: { ca, ...tlsCredentials(createCertificate(name, { issuer: root })) } }));
    const { session, stats } = await setup(
      t,
      "https",
      (req, res) => {
        res.setHeader("cache-control", "max-age=60");
        res.end((req.socket as tls.TLSSocket).getPeerCertificate().subject?.CN ?? "nobody");
      },
      { insecure: false, tls: { ca }, cacheConfig: {} },
      { ...credentials, ca, requestCert: true, rejectUnauthorized: false },
    );
    const names = async (path: string, options: Partial<NLcURLRequest>) => {
      const answers = [];
      for (const identity of [identities[0], identities[1], {}, identities[0]]) answers.push((await session.get(path, { ...identity, ...options })).text());
      return answers.join();
    };
    assert.equal(await names("cached", {}), "A,B,nobody,A");
    assert.equal(stats.requests.length, 3);
    assert.equal(await names("live", { cache: "no-store" }), "A,B,nobody,A");
    assert.deepEqual([stats.requests.length, stats.connections], [7, 3]);
  });
});

describe("Integration: a login that belongs to a connection", () => {
  for (const scheme of ["NTLM", "Negotiate"]) {
    it(`finishes its steps on one connection with ${scheme}`, { timeout: 5000 }, async (t) => {
      const expected = [undefined, `${scheme} first`, `${scheme} second`];
      const progress = new Map<net.Socket, number>();
      const { session, stats } = await setup(t, "http", (req, res) => {
        const step = progress.get(req.socket) ?? 0;
        const matches = req.headers.authorization === expected[step];
        progress.set(req.socket, matches ? step + 1 : 0);
        if (matches && step === 2) return void res.end("logged in");
        res.writeHead(401, { "www-authenticate": step === 1 ? `${scheme} challenge` : scheme }).end();
      });
      const statuses = [];
      for (const authorization of expected) statuses.push((await session.get("", { headers: authorization ? { authorization } : {} })).status);
      assert.deepEqual([statuses, stats.connections], [[401, 401, 200], 1]);
    });
  }
});

describe("Integration: a TLS session that is resumed", () => {
  const root = createCertificate("Test Root", { ca: true });
  const ca = root.cert;

  /** Start a TLS 1.3 server that closes each connection after its response, and records whether each one was resumed. */
  async function closing(t: TestContext, host: string) {
    const leaf = createCertificate("leaf", { issuer: root, host });
    const resumed: boolean[] = [];
    const { session, base } = await setup(
      t,
      "https",
      (req, res) => {
        resumed.push((req.socket as tls.TLSSocket).isSessionReused());
        res.setHeader("connection", "close");
        res.end("ok");
      },
      { insecure: false, tls: { ca }, dnsFamily: 4 },
      { ...tlsCredentials(leaf), minVersion: "TLSv1.3" },
    );
    const pin = `sha256//${createHash("sha256")
      .update(leaf.keys.publicKey.export({ type: "spki", format: "der" }))
      .digest("base64")}`;
    return { get: (options: Partial<NLcURLRequest>) => session.get(base.replace("127.0.0.1", "localhost"), options), resumed, pin };
  }

  it("does not skip the host name check after an insecure request", { timeout: 5000 }, async (t) => {
    const { get, resumed } = await closing(t, "other.test");
    await get({ insecure: true });
    await assert.rejects(get({}), { name: "TLSError", message: /Hostname\/IP does not match certificate's altnames/ });
    assert.deepEqual(resumed, [false]);
  });

  it("does not skip the pin check after a request without a pin", { timeout: 5000 }, async (t) => {
    const { get, resumed } = await closing(t, "localhost");
    await get({});
    await assert.rejects(get({ tls: { ca, pinnedPublicKey: `sha256//${Buffer.alloc(32).toString("base64")}` } }), { name: "TLSError", message: /^Certificate public key pin mismatch/ });
    assert.deepEqual(resumed, [false]);
  });

  it("is used by a request with the same options", { timeout: 5000 }, async (t) => {
    const { get, resumed, pin } = await closing(t, "localhost");
    const options = { tls: { ca, pinnedPublicKey: pin } };
    for (let i = 0; i < 3; i++) assert.equal((await get(options)).text(), "ok");
    assert.deepEqual(resumed, [false, true, true]);
  });
});

describe("Integration: the server name of a TLS connection", () => {
  const root = createCertificate("Test Root", { ca: true });
  const v4 = der(0x87, Buffer.from([127, 0, 0, 1]));
  const v6 = der(0x87, Buffer.from([...Array(15).fill(0), 1]));

  /** Start a server on an address that records the server name of each connection. */
  async function listen(t: TestContext, address: string, options: Parameters<typeof createCertificate>[1]) {
    const names: Array<string | false | null> = [];
    const server = https.createServer(tlsCredentials(createCertificate("leaf", { issuer: root, ...options })), (req, res) => {
      names.push((req.socket as tls.TLSSocket & { servername: string | false | null }).servername);
      res.end("ok");
    });
    server.listen(0, address);
    await once(server, "listening");
    const session = new NLcURLSession({ dns: { httpsRR: false }, tls: { ca: root.cert } });
    t.after(() => {
      session.close();
      server.close();
      server.closeAllConnections();
    });
    return { session, names, port: (server.address() as AddressInfo).port };
  }

  for (const [host, address, expected] of [
    ["127.0.0.1", "127.0.0.1", false],
    ["[::1]", "::1", false],
    ["localhost.", "127.0.0.1", "localhost"],
  ] as const) {
    it(`is ${expected || "missing"} for ${host}, and the certificate must still name the host`, { timeout: 5000 }, async (t) => {
      const named = await listen(t, address, { host: "localhost", names: [v4, v6] });
      await named.session.get(`https://${host}:${named.port}/`, { dnsFamily: address === "::1" ? 6 : 4 });
      await named.session.get(`https://${host}:${named.port}/`, { dnsFamily: address === "::1" ? 6 : 4, stealth: true, insecure: true });
      assert.deepEqual(named.names, [expected, expected]);

      const other = await listen(t, address, { host: "other.test" });
      await assert.rejects(other.session.get(`https://${host}:${other.port}/`, { dnsFamily: address === "::1" ? 6 : 4 }), { name: "TLSError", message: /does not match certificate's altnames/ });
      assert.deepEqual(other.names, []);
    });
  }
});

describe("Integration: the server name for a proxy and a DNS server", () => {
  it("is sent for a DNS name and missing for an address", { timeout: 5000 }, async (t) => {
    const names: string[] = [];
    let handshakes = 0;
    const server = tls.createServer({ ...cert, SNICallback: (name, done) => (names.push(name), done(null)) });
    server.on("tlsClientError", () => handshakes++);
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    t.after(() => server.close());
    const { port } = server.address() as AddressInfo;
    const untrusted = /self-signed certificate/;
    for (const host of ["localhost", "127.0.0.1"]) {
      await assert.rejects(httpProxyConnect({ host, port, secure: true, family: 4 }, "example.test", 80), untrusted);
    }
    await assert.rejects(new DoHResolver({ server: `https://127.0.0.1:${port}/dns-query` }).query("example.test", "A"), untrusted);
    await until(() => handshakes === 3);
    assert.deepEqual(names, ["localhost"]);
  });
});

describe("Integration: ECH", () => {
  const { publicKey } = generateKeyPairSync("x25519");
  const publicName = Buffer.from("public.example");
  const contents = Buffer.concat([Buffer.from([1, 0, 0x20, 0, 32]), publicKey.export({ type: "spki", format: "der" }).subarray(-32), Buffer.from([0, 4, 0, 1, 0, 1, 0, publicName.length]), publicName, Buffer.from([0, 0])]);
  const echConfigList = Buffer.concat([Buffer.from([0, contents.length + 4, 0xfe, 0x0d, 0, contents.length]), contents]);

  /** Start a server without ECH that records the server name of each handshake. */
  async function start(t: TestContext, config: NLcURLSessionConfig) {
    const names: string[] = [];
    const { session, base, stats } = await setup(t, "https", (_req, res) => void res.end("ok"), { dnsFamily: 4, ...config }, { ...cert, SNICallback: (name, done) => (names.push(name), done(null)) });
    return { get: (options: Partial<NLcURLRequest>) => session.get(base.replace("127.0.0.1", "localhost"), options), names, stats };
  }

  it("is not sent when it is disabled, also with an echConfigList", { timeout: 5000 }, async (t) => {
    const { get, names } = await start(t, { stealth: true });
    await assert.rejects(get({ ech: { echConfigList } }), { name: "TLSError", message: "Server rejected ECH" });
    assert.equal((await get({ ech: { enabled: false, echConfigList } })).text(), "ok");
    assert.deepEqual(names, ["public.example", "localhost"]);
  });

  const needsStealth = "Explicit ECH requires stealth TLS";
  const noGrease = "Explicit ECH GREASE is not supported";
  for (const [stealth, name, options, message] of [
    [false, "echConfigList", { ech: { echConfigList } }, needsStealth],
    [false, "enabled", { ech: { enabled: true } }, needsStealth],
    [false, "grease", { ech: { grease: true } }, noGrease],
    [true, "grease", { ech: { grease: true } }, noGrease],
    [true, "crl", { tls: { crl: "list" } }, "Stealth TLS does not support certificate revocation lists"],
  ] as Array<[boolean, string, Partial<NLcURLRequest>, string]>) {
    it(`option ${name} is refused once on ${stealth ? "stealth" : "standard"} TLS, before anything connects`, { timeout: 5000 }, async (t) => {
      const { get, stats } = await start(t, { stealth, retry: { count: 2, delay: 1, jitter: 0, retryOn: (err) => err !== null } });
      const { mock } = t.mock.method(ProtocolNegotiator.prototype, "send");
      await assert.rejects(get(options), { name: "NLcURLError", code: "ERR_VALIDATION", message });
      assert.deepEqual([mock.callCount(), stats.connections], [1, 0]);
      if (options.ech) assert.equal((await get({ ech: { ...options.ech, enabled: false } })).text(), "ok");
    });
  }

  it("uses a configuration from DNS only with stealth TLS", { timeout: 5000 }, async (t) => {
    t.mock.method(HTTPSRRResolver.prototype, "resolve", async () => ({ svcb: [], addresses: [], echConfigList }));
    const { get, names } = await start(t, { dns: { httpsRR: true } });
    await assert.rejects(get({ stealth: true }), { name: "TLSError", message: "Server rejected ECH" });
    assert.equal((await get({})).text(), "ok");
    assert.deepEqual(names, ["public.example", "localhost"]);
  });
});

describe("Integration: a streamed response without a body", () => {
  const cases: Array<[string, "GET" | "HEAD", number, http.OutgoingHttpHeaders]> = [
    ["HEAD", "HEAD", 200, { "content-length": "100" }],
    ["204", "GET", 204, {}],
    ["304", "GET", 304, {}],
    ["200 with length 0", "GET", 200, { "content-length": "0" }],
    ["200 without a length", "GET", 200, {}],
  ];
  for (const protocol of ["http", "h2"] as const) {
    for (const [name, method, status, headers] of cases) {
      it(`is empty for ${name} with a content encoding over ${protocol}`, { timeout: 5000 }, async (t) => {
        const { session } = await setup(t, protocol, (_req, res) => void res.writeHead(status, { "content-encoding": "gzip, br", ...headers }).end());
        const response = await session.request({ url: "", method, stream: true });
        const ended = finished(response.body!);
        assert.equal(await text(response.body!), "");
        await ended;
        assert.deepEqual([response.status, response.headers["content-encoding"], response.httpVersion], [status, "gzip, br", protocol === "h2" ? "h2" : "HTTP/1.1"]);
      });
    }
  }
});
