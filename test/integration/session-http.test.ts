import { describe, it, type TestContext } from "node:test";
import { strict as assert } from "node:assert";
import { once } from "node:events";
import * as http from "node:http";
import * as http2 from "node:http2";
import * as net from "node:net";
import type { AddressInfo } from "node:net";
import { text } from "node:stream/consumers";
import { gunzipSync, gzipSync } from "node:zlib";

import { NLcURLSession } from "../../src/core/session.js";
import type { NLcURLSessionConfig } from "../../src/core/request.js";
import { createSelfSignedCert } from "../helpers/self-signed.js";

type Handler = (req: http.IncomingMessage, res: http.ServerResponse, body: Buffer) => void;

/** Start a local server that records "METHOD path" for each request, and a session that uses it as its base URL. */
async function setup(t: TestContext, handler: Handler, config: NLcURLSessionConfig = {}) {
  const requests: string[] = [];
  const server = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    requests.push(`${req.method} ${req.url}`);
    handler(req, res, Buffer.concat(chunks));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
  const session = new NLcURLSession({ baseURL: base, ...config });
  t.after(() => {
    session.close();
    server.close();
    server.closeAllConnections();
  });
  return { session, base, requests };
}

const cacheable: Handler = (_req, res) => {
  res.setHeader("cache-control", "max-age=60");
  res.end("ok");
};

describe("Integration: session compressBody", () => {
  it("leaves a body alone when an interceptor already set Content-Encoding", { timeout: 2000 }, async (t) => {
    const body = gzipSync("x".repeat(100_000), { level: 0 });
    let encoding: string | undefined;
    let received: Buffer | undefined;
    const { session } = await setup(
      t,
      (req, res, data) => {
        encoding = req.headers["content-encoding"];
        received = data;
        res.end();
      },
      { compressBody: "br" },
    );
    session.onRequest((req) => ({ ...req, headers: { ...req.headers, "Content-Encoding": "gzip" } }));
    await session.post("upload", body);
    assert.equal(encoding, "gzip");
    assert.ok(received?.equals(body));
  });
});

describe("Integration: session compressBody with raw bytes", () => {
  it("compresses a Uint8Array", { timeout: 2000 }, async (t) => {
    let encoding: string | undefined;
    let received: Buffer | undefined;
    const { session } = await setup(
      t,
      (req, res, data) => {
        encoding = req.headers["content-encoding"];
        received = data;
        res.end();
      },
      { compressBody: "gzip" },
    );
    const body = new Uint8Array(5000).fill(65);
    await session.post("upload", body);
    assert.equal(encoding, "gzip");
    assert.ok(gunzipSync(received!).equals(body));
  });
});

describe("Integration: session throwOnError with the cache", () => {
  it("throws for a cached 404 on every call", { timeout: 2000 }, async (t) => {
    const { session, requests } = await setup(
      t,
      (_req, res) => {
        res.writeHead(404, { "cache-control": "max-age=60" });
        res.end("missing");
      },
      { throwOnError: true, cacheConfig: {} },
    );
    await assert.rejects(session.get("missing"), { name: "HTTPError", statusCode: 404 });
    await assert.rejects(session.get("missing"), { name: "HTTPError", statusCode: 404 });
    assert.deepEqual(requests, ["GET /missing"]);
  });

  it("throws for the 504 of an only-if-cached miss", { timeout: 2000 }, async (t) => {
    const { session, requests } = await setup(t, cacheable, { throwOnError: true, cacheConfig: {} });
    await assert.rejects(session.get("page", { cache: "only-if-cached" }), { name: "HTTPError", statusCode: 504 });
    assert.deepEqual(requests, []);
  });
});

describe("Integration: session baseURL", () => {
  it("prefers the request baseURL over the session baseURL", { timeout: 2000 }, async (t) => {
    const { session, base, requests } = await setup(t, (_req, res) => res.end());
    await session.get("x", { baseURL: `${base}request/` });
    await session.get("x");
    assert.deepEqual(requests, ["GET /request/x", "GET /x"]);
  });
});

describe("Integration: session redirects to a visited URL", () => {
  it("follows a 303 from POST to GET of the same URL", { timeout: 2000 }, async (t) => {
    const { session, requests } = await setup(t, (req, res) => {
      if (req.method === "POST") res.writeHead(303, { location: "/login" });
      res.end(req.method === "POST" ? "" : "page");
    });
    const response = await session.post("login", "user=a");
    assert.equal(response.status, 200);
    assert.equal(response.text(), "page");
    assert.deepEqual(requests, ["POST /login", "GET /login"]);
  });

  it("sends the cookie that a page sets when it redirects to itself", { timeout: 2000 }, async (t) => {
    const { session, requests } = await setup(t, (req, res) => {
      if (req.headers.cookie === "seen=1") return res.end("open");
      res.writeHead(302, { location: "/gate", "set-cookie": "seen=1" });
      res.end();
    });
    const response = await session.get("gate");
    assert.equal(response.status, 200);
    assert.equal(response.text(), "open");
    assert.deepEqual(requests, ["GET /gate", "GET /gate"]);
  });

  it("ends a real loop at maxRedirects", { timeout: 2000 }, async (t) => {
    const { session, requests } = await setup(t, (_req, res) => {
      res.writeHead(302, { location: "/loop" });
      res.end();
    });
    await assert.rejects(session.get("loop", { maxRedirects: 3 }), { code: "ERR_MAX_REDIRECTS" });
    assert.equal(requests.length, 4);
  });
});

describe("Integration: session cache invalidation", () => {
  for (const [method, status] of [
    ["POST", 200],
    ["PUT", 200],
    ["PATCH", 200],
    ["DELETE", 200],
    ["POST", 303],
  ] as const) {
    it(`clears the entry after ${method} with status ${status}`, { timeout: 2000 }, async (t) => {
      const { session, requests } = await setup(
        t,
        (req, res, body) => {
          if (req.method === "GET") return cacheable(req, res, body);
          res.writeHead(status, status === 303 ? { location: "/done" } : {});
          res.end();
        },
        { cacheConfig: {} },
      );
      await session.get("item");
      await session.request({ url: "item", method });
      await session.get("item");
      assert.equal(requests.filter((line) => line === "GET /item").length, 2);
    });
  }

  it("keeps the entry after a failed POST and after OPTIONS", { timeout: 2000 }, async (t) => {
    const { session, requests } = await setup(
      t,
      (req, res, body) => {
        if (req.method === "GET") return cacheable(req, res, body);
        res.writeHead(req.method === "POST" ? 500 : 200);
        res.end();
      },
      { cacheConfig: {} },
    );
    await session.get("item");
    await session.post("item", "a=1");
    await session.options("item");
    await session.get("item");
    assert.deepEqual(requests, ["GET /item", "POST /item", "OPTIONS /item"]);
  });
});

describe("Integration: session cache with a no-store request", () => {
  it("does not store the response", { timeout: 2000 }, async (t) => {
    const { session, requests } = await setup(t, cacheable, { cacheConfig: {} });
    await session.get("item", { headers: { "cache-control": "no-store" } });
    assert.equal(session.getCache()?.size, 0);
    await session.get("item");
    assert.deepEqual(requests, ["GET /item", "GET /item"]);
  });
});

describe("Integration: session redirects with a streamed response", () => {
  const bodies: Array<[string, (res: http.ServerResponse) => void]> = [
    ["a large", (res) => void res.end(Buffer.alloc(2_000_000))],
    [
      "a late",
      (res) => {
        res.write("01234");
        setTimeout(() => res.end("56789"), 100);
      },
    ],
    [
      "an endless",
      (res) => {
        const timer = setInterval(() => res.write("more"), 5);
        res.on("close", () => clearInterval(timer));
      },
    ],
  ];
  for (const [name, sendBody] of bodies) {
    it(`does not read ${name} redirect body as the next response`, { timeout: 2000 }, async (t) => {
      let visits = 0;
      const { session } = await setup(t, (_req, res) => {
        if (++visits > 1) {
          res.end("final");
          return;
        }
        res.writeHead(302, { location: "/page" });
        sendBody(res);
      });
      const response = await session.get("page", { stream: true });
      assert.equal(await text(response.body!), "final");
    });
  }

  for (const [name, headers, options] of [
    ["when followRedirects is false", { location: "/other" }, { followRedirects: false }],
    ["without a Location header", {}, {}],
  ] as const) {
    it(`returns the redirect body ${name}`, { timeout: 2000 }, async (t) => {
      const { session } = await setup(t, (_req, res) => {
        res.writeHead(302, headers);
        res.write("mo");
        setTimeout(() => res.end("ved"), 20);
      });
      const response = await session.get("page", { stream: true, ...options });
      assert.equal(response.status, 302);
      assert.equal(await text(response.body!), "moved");
    });
  }
});

describe("Integration: session with a streamed response that times out", () => {
  it("sends the next request on a new connection", { timeout: 2000 }, async (t) => {
    const { session } = await setup(t, (req, res) => {
      if (req.url === "/stalled") res.write("start");
      else res.end("ok");
    });
    const { body } = await session.get("stalled", { stream: true, timeout: 100 });
    await assert.rejects(text(body!), { name: "TimeoutError" });
    assert.equal((await session.get("next", { timeout: 500 })).text(), "ok");
  });
});

describe("Integration: session with a ReadableStream body", () => {
  const content = "payload ".repeat(500);
  const source = (data: string) =>
    new ReadableStream<Uint8Array>({
      start(controller) {
        if (data) controller.enqueue(Buffer.from(data));
        controller.close();
      },
    });

  const cases: Array<[string, number, http.OutgoingHttpHeaders, NLcURLSessionConfig]> = [
    ["after a 307", 307, { location: "/upload" }, {}],
    ["after a 308", 308, { location: "/upload" }, {}],
    ["on a retry", 503, {}, { retry: { count: 1, delay: 1, jitter: 0 } }],
    ["after a digest challenge", 401, { "www-authenticate": 'Digest realm="r", nonce="n", qop="auth"' }, { auth: { type: "digest", username: "u", password: "p" } }],
  ];
  for (const [name, status, headers, config] of cases) {
    it(`sends the body again ${name}`, { timeout: 2000 }, async (t) => {
      const received: string[] = [];
      const { session } = await setup(
        t,
        (_req, res, body) => {
          received.push(body.toString());
          if (received.length === 1) res.writeHead(status, headers);
          res.end();
        },
        config,
      );
      assert.equal((await session.put("upload", source(content))).status, 200);
      assert.deepEqual(received, [content, content]);
    });
  }

  for (const [name, data] of [
    ["the body", content],
    ["an empty body", ""],
  ] as const) {
    it(`sends ${name} again over HTTP/2`, { timeout: 2000 }, async (t) => {
      const received: string[] = [];
      const server = http2.createSecureServer(createSelfSignedCert(), async (req, res) => {
        received.push(await text(req));
        if (received.length === 1) res.writeHead(307, { location: "/upload" });
        res.end();
      });
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      const session = new NLcURLSession({ insecure: true, dns: { httpsRR: false } });
      t.after(() => {
        session.close();
        server.close();
      });
      const response = await session.put(`https://localhost:${(server.address() as AddressInfo).port}/upload`, source(data));
      assert.equal(response.httpVersion, "h2");
      assert.deepEqual(received, [data, data]);
    });
  }

  it("rejects when the signal aborts while the stream has no data", { timeout: 2000 }, async (t) => {
    const { session, requests } = await setup(t, (_req, res) => void res.end());
    const controller = new AbortController();
    setTimeout(() => controller.abort(), 20);
    await assert.rejects(session.post("upload", new ReadableStream<Uint8Array>(), { signal: controller.signal }), { name: "AbortError" });
    assert.deepEqual(requests, []);
  });
});

describe("Integration: session cache with a streamed response", () => {
  it("does not store it, and streams an entry that is stored", { timeout: 2000 }, async (t) => {
    const { session, requests } = await setup(t, cacheable, { cacheConfig: {} });
    assert.equal(await text((await session.get("item", { stream: true })).body!), "ok");
    assert.equal((await session.get("item")).text(), "ok");
    assert.equal(await text((await session.get("item", { stream: true })).body!), "ok");
    assert.deepEqual(requests, ["GET /item", "GET /item"]);
  });

  it("streams the stored body after a 304", { timeout: 2000 }, async (t) => {
    const { session } = await setup(
      t,
      (req, res) => {
        res.writeHead(req.headers["if-none-match"] ? 304 : 200, { etag: '"1"', "cache-control": "max-age=0", "content-encoding": "gzip" });
        res.end(req.headers["if-none-match"] ? undefined : gzipSync("stored"));
      },
      { cacheConfig: {} },
    );
    await session.get("item");
    const response = await session.get("item", { stream: true });
    assert.equal(response.status, 200);
    assert.equal(await text(response.body!), "stored");
    assert.equal((await session.get("item")).text(), "stored");
  });
});

describe("Integration: session cache with redirects", () => {
  it("stores the final response only under its own URL", { timeout: 2000 }, async (t) => {
    let target = "/one";
    const { session, requests } = await setup(
      t,
      (req, res) => {
        if (req.url === "/start") res.writeHead(req.method === "POST" ? 303 : 302, { location: target, "cache-control": "no-store" });
        else res.setHeader("cache-control", "max-age=60");
        res.end(req.url);
      },
      { cacheConfig: {} },
    );
    assert.equal((await session.get("start")).text(), "/one");
    target = "/two";
    assert.equal((await session.get("start")).text(), "/two");
    assert.equal((await session.get("one")).text(), "/one");
    target = "/three";
    assert.equal((await session.post("start", "a=1")).text(), "/three");
    assert.equal((await session.get("three")).text(), "/three");
    assert.deepEqual(requests, ["GET /start", "GET /one", "GET /start", "GET /two", "POST /start", "GET /three"]);
  });

  it("does not send the validators of the first URL to the redirect target", { timeout: 2000 }, async (t) => {
    let moved = false;
    const { session } = await setup(
      t,
      (req, res) => {
        if (req.url === "/page" && moved) res.writeHead(302, { location: "/other" });
        else if (req.headers["if-none-match"]) res.writeHead(304);
        else res.writeHead(200, { etag: '"same"', "cache-control": "max-age=0" });
        res.end(req.url);
      },
      { cacheConfig: {} },
    );
    await session.get("page");
    moved = true;
    const response = await session.get("page");
    assert.deepEqual([response.status, response.text()], [200, "/other"]);
  });
});

describe("Integration: session proxy for redirect targets", () => {
  /** Start a CONNECT proxy that sends every host to 127.0.0.1 and records the host names. */
  async function startProxy(t: TestContext): Promise<{ url: string; hosts: string[] }> {
    const hosts: string[] = [];
    const proxy = http.createServer();
    proxy.on("connect", (req, client) => {
      const [host, port] = req.url!.split(":") as [string, string];
      hosts.push(host);
      const upstream = net.connect(Number(port), "127.0.0.1", () => {
        client.write("HTTP/1.1 200 OK\r\n\r\n");
        upstream.pipe(client).pipe(upstream);
      });
      upstream.on("error", () => client.destroy());
      client.on("error", () => upstream.destroy());
    });
    proxy.listen(0, "127.0.0.1");
    await once(proxy, "listening");
    t.after(() => {
      proxy.close();
      proxy.closeAllConnections();
    });
    return { url: `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`, hosts };
  }

  for (const [name, from, to, useOption, expected] of [
    ["goes direct to a NO_PROXY host", "localhost", "127.0.0.1", false, ["localhost"]],
    ["uses the proxy after a NO_PROXY host", "127.0.0.1", "localhost", false, ["localhost"]],
    ["keeps the proxy option for every host", "localhost", "127.0.0.1", true, ["localhost", "127.0.0.1"]],
  ] as const) {
    it(name, { timeout: 2000 }, async (t) => {
      const proxy = await startProxy(t);
      const { session, base } = await setup(t, (req, res) => {
        if (req.url === "/start") res.writeHead(302, { location: `${base.replace("127.0.0.1", to)}end` });
        res.end("end");
      });
      const saved = { ...process.env };
      t.after(() => {
        for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key];
        Object.assign(process.env, saved);
      });
      for (const key of Object.keys(process.env)) if (/^(https?|all|no)_proxy$/i.test(key)) delete process.env[key];
      process.env["HTTP_PROXY"] = proxy.url;
      process.env["NO_PROXY"] = "127.0.0.1";
      const response = await session.get(`${base.replace("127.0.0.1", from)}start`, { dnsFamily: 4, ...(useOption ? { proxy: proxy.url } : {}) });
      assert.equal(response.text(), "end");
      assert.deepEqual(proxy.hosts, expected);
    });
  }
});
