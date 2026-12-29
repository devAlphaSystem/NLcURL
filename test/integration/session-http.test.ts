import { describe, it, type TestContext } from "node:test";
import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { once } from "node:events";
import * as http from "node:http";
import * as http2 from "node:http2";
import * as net from "node:net";
import type { AddressInfo } from "node:net";
import { text } from "node:stream/consumers";
import * as vm from "node:vm";
import { gunzipSync, gzipSync } from "node:zlib";

import { NLcURLSession, type RequestOptions } from "../../src/core/session.js";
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

describe("Integration: session maxResponseSize with the cache", () => {
  it("refuses a cached body over the limit, and gives one that fits", { timeout: 2000 }, async (t) => {
    const { session, requests } = await setup(t, cacheable, { cacheConfig: {} });
    assert.equal((await session.get("page")).text(), "ok");
    await assert.rejects(session.get("page", { maxResponseSize: 1 }), { name: "NLcURLError", code: "ERR_BODY_TOO_LARGE" });
    assert.equal((await session.get("page", { maxResponseSize: 2 })).text(), "ok");
    assert.deepEqual(requests, ["GET /page"]);
  });
});

describe("Integration: session with a delay that a timer cannot hold", () => {
  it("refuses the timeout of a DoH server", () => {
    assert.throws(() => new NLcURLSession({ dns: { doh: { server: "https://127.0.0.1/dns-query", timeout: 2 ** 31 } } }), { code: "ERR_VALIDATION" });
  });

  it("does not retry at once when the backoff grows too long", { timeout: 2000 }, async (t) => {
    const { session, requests } = await setup(t, (_req, res) => void res.writeHead(503).end(), { retry: { count: 2, delay: 2 ** 30, jitter: 0 } });
    const delays: number[] = [];
    const { setTimeout: original } = globalThis;
    t.mock.method(globalThis, "setTimeout", ((callback: () => void, ms: number) => {
      if (ms < 2 ** 30) return original(callback, ms);
      delays.push(ms);
      return setImmediate(callback);
    }) as never);
    assert.equal((await session.get("page")).status, 503);
    assert.deepEqual([delays, requests.length], [[2 ** 30, 2 ** 31 - 1], 3]);
  });
});

describe("Integration: session cache mode", () => {
  it("applies only-if-cached of the session to each request without its own mode", { timeout: 2000 }, async (t) => {
    const { session, requests } = await setup(t, cacheable, { cacheConfig: { mode: "only-if-cached" } });
    assert.equal((await session.get("page")).status, 504);
    assert.deepEqual(requests, []);
    assert.equal((await session.get("page", { cache: "default" })).text(), "ok");
    const cached = await session.get("page");
    assert.deepEqual([cached.status, cached.text(), requests], [200, "ok", ["GET /page"]]);
  });
});

describe("Integration: a URL that an interceptor changes", () => {
  it("is resolved against the base URL and does not get the params again", { timeout: 2000 }, async (t) => {
    const { session, requests } = await setup(t, (_req, res) => void res.end());
    let seen: string | undefined;
    session.onRequest((req) => {
      seen = req.url;
      return { ...req, url: "other?b=2" };
    });
    const { url } = await session.get("start", { params: { a: 1 } });
    assert.equal(new URL(seen!).search, "?a=1");
    assert.equal(new URL(url).pathname, "/other");
    assert.deepEqual(requests, ["GET /other?b=2"]);
  });

  it("is refused for a dangerous port before anything connects", { timeout: 2000 }, async (t) => {
    let connections = 0;
    const proxy = net.createServer((socket) => {
      connections++;
      socket.destroy();
    });
    proxy.listen(0, "127.0.0.1");
    await once(proxy, "listening");
    t.after(() => proxy.close());
    const { session } = await setup(t, (_req, res) => void res.end(), { blockDangerousPorts: true, proxy: `http://127.0.0.1:${(proxy.address() as AddressInfo).port}` });
    session.onRequest((req) => ({ ...req, url: "http://localhost:22/" }));
    await assert.rejects(session.get("start"), { code: "ERR_VALIDATION", message: "Request to dangerous port 22 is blocked" });
    assert.equal(connections, 0);
  });
});

describe("Integration: session digest authentication after a redirect", () => {
  const challenge = { "www-authenticate": 'Digest realm="r", nonce="n", qop="auth"' };
  const auth = { type: "digest", username: "u", password: "p" } as const;

  for (const [method, status, data] of [
    ["GET", 302, ""],
    ["POST", 307, "payload"],
  ] as const) {
    it(`answers the challenge for the URL that sent it after a ${method} with status ${status}`, { timeout: 2000 }, async (t) => {
      const answers: string[] = [];
      const bodies: string[] = [];
      const { session, requests } = await setup(t, (req, res, body) => {
        bodies.push(body.toString());
        if (req.url === "/start") res.writeHead(status, { location: "/protected" });
        else if (req.headers.authorization) answers.push(req.headers.authorization);
        else res.writeHead(401, challenge);
        res.end();
      });
      const response = await session.request({ url: "start", method, auth, ...(data ? { body: data } : {}) });
      assert.deepEqual([response.status, response.redirectCount], [200, 1]);
      assert.deepEqual(requests, [`${method} /start`, `${method} /protected`, `${method} /protected`]);
      assert.deepEqual(bodies, [data, data, data]);
      const field = (name: string) => new RegExp(`${name}="?([^",]+)`).exec(answers[0]!)![1];
      const md5 = (data: string) => createHash("md5").update(data).digest("hex");
      assert.equal(field(" uri"), "/protected");
      assert.equal(field(" response"), md5(`${md5("u:r:p")}:n:${field(" nc")}:${field(" cnonce")}:auth:${md5(`${method}:/protected`)}`));
    });
  }

  it("does not answer the challenge of another origin", { timeout: 2000 }, async (t) => {
    const other = await setup(t, (_req, res) => void res.writeHead(401, challenge).end());
    const { session, requests } = await setup(t, (_req, res) => void res.writeHead(302, { location: other.base }).end());
    assert.equal((await session.get("start", { auth })).status, 401);
    assert.deepEqual([requests, other.requests], [["GET /start"], ["GET /"]]);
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

describe("Integration: a request with an invalid URL", () => {
  for (const [name, url] of [
    ["null", null],
    ["a number", 5],
    ["an incomplete address", "http://["],
  ] as Array<[string, string]>) {
    it(`is refused for ${name}, also with params`, { timeout: 2000 }, async (t) => {
      const { session, requests } = await setup(t, (_req, res) => void res.end());
      await assert.rejects(session.get(url, { params: { a: 1 } }), { name: "NLcURLError", code: "ERR_VALIDATION" });
      assert.deepEqual(requests, []);
    });
  }
});

describe("Integration: a redirect to a URL with credentials", () => {
  it("is followed without them, and its response can be cached", { timeout: 2000 }, async (t) => {
    const { session, base, requests } = await setup(
      t,
      (req, res, body) => {
        if (req.url === "/end") return cacheable(req, res, body);
        res.writeHead(302, { location: `${base.replace("//", "//user:pass@")}end` }).end();
      },
      { cacheConfig: {} },
    );
    const { status, url } = await session.get("start");
    assert.deepEqual([status, url], [200, `${base}end`]);
    assert.equal((await session.get("end")).text(), "ok");
    assert.deepEqual(requests, ["GET /start", "GET /end"]);
  });
});

describe("Integration: a private address in baseURL", () => {
  for (const [flagOn, config, options] of [
    ["session", { blockPrivateIPs: true }, {}],
    ["request", {}, { blockPrivateIPs: true }],
  ] as const) {
    for (const baseOn of ["session", "request"]) {
      it(`of the ${baseOn} is refused with blockPrivateIPs on the ${flagOn}`, { timeout: 2000 }, async (t) => {
        const { base, requests } = await setup(t, (_req, res) => void res.end());
        const session = new NLcURLSession({ ...config, ...(baseOn === "session" ? { baseURL: base } : {}) });
        t.after(() => session.close());
        await assert.rejects(session.get("page", { ...options, ...(baseOn === "request" ? { baseURL: base } : {}) }), { code: "ERR_VALIDATION", message: "Request to private/reserved IP address 127.0.0.1 is blocked" });
        assert.deepEqual(requests, []);
      });
    }
  }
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

  it("counts the followed redirects when the last response has no Location header", { timeout: 2000 }, async (t) => {
    const { session, base } = await setup(t, (req, res) => void res.writeHead(302, req.url === "/start" ? { location: "/end" } : {}).end("no target"));
    const redirected = await session.get("start", { maxRedirects: 1 });
    assert.deepEqual([redirected.status, redirected.url, redirected.redirectCount, redirected.text()], [302, `${base}end`, 1, "no target"]);
    const direct = await session.get("end", { maxRedirects: 0 });
    assert.deepEqual([direct.status, direct.url, direct.redirectCount], [302, `${base}end`, 0]);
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

describe("Integration: session cookies and credentials on redirects", () => {
  /** Record the headers of each request, and redirect each path in the map to its target. */
  function redirecting(seen: Record<string, http.IncomingHttpHeaders>, targets: Record<string, { status?: number; location: string; cookies?: string[] }>): Handler {
    return (req, res) => {
      seen[req.url!] = req.headers;
      const target = targets[req.url!];
      if (target) res.writeHead(target.status ?? 302, { location: target.location, ...(target.cookies && { "set-cookie": target.cookies }) });
      res.end();
    };
  }
  const cookiesOf = (seen: Record<string, http.IncomingHttpHeaders>) => Object.fromEntries(Object.entries(seen).map(([path, headers]) => [path, headers.cookie]));

  it("send the caller's cookies again on the same origin, with the jar cookies that match each URL", { timeout: 2000 }, async (t) => {
    const seen: Record<string, http.IncomingHttpHeaders> = {};
    const { session } = await setup(
      t,
      redirecting(seen, {
        "/start": { location: "/app/one", cookies: ["sid=1; Path=/app", "theme=light; Path=/"] },
        "/app/one": { location: "/app/two", cookies: ["sid=2; Path=/app"] },
        "/app/two": { location: "/end" },
      }),
    );
    await session.get("start", { headers: { cookie: "caller=a=b; theme=dark" } });
    assert.deepEqual(cookiesOf(seen), {
      "/start": "caller=a=b; theme=dark",
      "/app/one": "caller=a=b; theme=dark; sid=1",
      "/app/two": "caller=a=b; theme=dark; sid=2",
      "/end": "caller=a=b; theme=dark",
    });
    const stored = session.getCookies()!.all({ includeHttpOnly: true });
    assert.deepEqual(stored.map(({ name, value }) => `${name}=${value}`).sort(), ["sid=2", "theme=light"]);
  });

  it("show an interceptor only the caller's cookies, send its value instead of the jar value, and each jar cookie only on its path", { timeout: 2000 }, async (t) => {
    const seen: Record<string, http.IncomingHttpHeaders> = {};
    const { session, base } = await setup(t, redirecting(seen, { "/app/start": { location: "/end" } }));
    const stored = ["theme=light; Path=/", "twice=app; Path=/app", "same=1; Path=/app", "twice=root; Path=/"];
    session.getCookies()!.setCookies(
      {},
      new URL(base),
      stored.map((cookie) => ["set-cookie", cookie]),
    );
    let visible: string | undefined;
    session.onRequest((req) => {
      visible = req.headers!["cookie"];
      return { ...req, headers: { ...req.headers, Cookie: `${visible}; theme=dark; same=1` } };
    });
    await session.get("app/start", { headers: { cookie: "caller=1" } });
    assert.equal(visible, "caller=1");
    assert.deepEqual(cookiesOf(seen), { "/app/start": "caller=1; theme=dark; same=1; twice=app; twice=root", "/end": "caller=1; theme=dark; same=1; twice=root" });
  });

  it("send no caller cookie or XSRF header to another port, or back to the first one", { timeout: 2000 }, async (t) => {
    const seenA: Record<string, http.IncomingHttpHeaders> = {};
    const seenB: Record<string, http.IncomingHttpHeaders> = {};
    const targets = { "/one": { location: "/two" }, "/two": { location: "" } };
    const b = await setup(t, redirecting(seenB, targets));
    const { session, base } = await setup(t, redirecting(seenA, { "/start": { location: `${b.base}one` } }), { cookieJar: false });
    targets["/two"].location = `${base}end`;
    await session.get("start", { headers: { cookie: "caller=1", "x-xsrf-token": "token" } });
    const credentials = ({ cookie, "x-xsrf-token": xsrf }: http.IncomingHttpHeaders) => [cookie, xsrf];
    assert.deepEqual(credentials(seenA["/start"]!), ["caller=1", "token"]);
    assert.deepEqual([seenB["/one"]!, seenB["/two"]!, seenA["/end"]!].map(credentials), Array(3).fill([undefined, undefined]));
  });

  for (const status of [302, 307]) {
    it(`send no credentials that an interceptor adds in any letter case to another origin after a ${status}`, { timeout: 2000 }, async (t) => {
      const seenA: Record<string, http.IncomingHttpHeaders> = {};
      const seenB: Record<string, http.IncomingHttpHeaders> = {};
      const b = await setup(t, redirecting(seenB, {}));
      const { session } = await setup(t, redirecting(seenA, { "/start": { status, location: `${b.base}end` } }));
      session.onRequest((req) => ({ ...req, headers: { ...req.headers, Authorization: "Bearer a", "PROXY-Authorization": "Basic b", Cookie: "c=1", "X-Control": "kept" } }));
      await session.get("start");
      const picked = ({ authorization, "proxy-authorization": proxy, cookie, "x-control": control }: http.IncomingHttpHeaders) => [authorization, proxy, cookie, control];
      assert.deepEqual(picked(seenA["/start"]!), ["Bearer a", "Basic b", "c=1", "kept"]);
      assert.deepEqual(picked(seenB["/end"]!), [undefined, undefined, undefined, "kept"]);
    });
  }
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

  for (const [name, options] of [
    ["without a signal", {}],
    ["with a signal", { signal: new AbortController().signal }],
  ] as const) {
    it(`rejects with an Error when the stream fails with a string ${name}`, { timeout: 2000 }, async (t) => {
      const { session, requests } = await setup(t, (_req, res) => void res.end());
      const failing = new ReadableStream<Uint8Array>({ start: (controller) => controller.error("source failed") });
      await assert.rejects(session.post("upload", failing, options), (err) => err instanceof Error && err.message === "source failed" && "code" in err && err.code === "ERR_UNKNOWN");
      assert.deepEqual(requests, []);
    });
  }

  it("rejects with the error of the stream itself when it comes from another realm", { timeout: 2000 }, async (t) => {
    const { session } = await setup(t, (_req, res) => void res.end());
    const foreign: unknown = vm.runInNewContext(`Object.assign(new Error("source failed"), { code: "EFOREIGN" })`);
    assert.equal(foreign instanceof Error, false);
    const failing = new ReadableStream<Uint8Array>({ start: (controller) => controller.error(foreign) });
    await assert.rejects(session.post("upload", failing), (err) => err === foreign);
  });

  it("rejects with the error of a callback itself when it comes from another realm, and shows it to retryOn", { timeout: 2000 }, async (t) => {
    const shown: unknown[] = [];
    const retry = { count: 1, delay: 1, jitter: 0, retryOn: (err: Error | null) => shown.push(err) < 0 };
    const hint: Handler = (_req, res) => {
      res.writeEarlyHints({ link: "</style.css>; rel=preload" });
      res.end();
    };
    const { session } = await setup(t, hint, { retry });
    const foreign: unknown = vm.runInNewContext(`Object.assign(new Error("callback failed"), { code: "EFOREIGN" })`);
    const fail = () => {
      throw foreign;
    };
    const callbacks: RequestOptions[] = [{ onEarlyHints: fail }, { onUploadProgress: ({ percent }) => (percent === 100 ? fail() : undefined) }];
    for (const callback of callbacks) await assert.rejects(session.post("upload", "data", callback), (err) => err === foreign);
    assert.deepEqual([shown.length, shown.every((err) => err === foreign)], [2, true]);
  });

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

describe("Integration: session cache with repeated header fields", () => {
  for (const stream of [false, true]) {
    it(`gives each value of a ${stream ? "streamed" : "buffered"} response, from the cache and after a 304`, { timeout: 2000 }, async (t) => {
      const { session, requests } = await setup(
        t,
        (req, res) => {
          if (req.headers["if-none-match"]) res.writeHead(304, ["X-Note", "three", "X-Note", "four"]);
          else res.writeHead(200, ["ETag", '"1"', "Cache-Control", "max-age=60", "Set-Cookie", "a=1", "Set-Cookie", "b=2", "X-Note", "one", "X-Note", "two"]);
          res.end();
        },
        { cacheConfig: {} },
      );
      await session.get("item");
      const fields = async (options: RequestOptions) => {
        const response = await session.get("item", { ...options, stream });
        response.body?.resume();
        const names = response.rawHeaders.map(([name]) => name);
        return [response.status, response.getAll("set-cookie"), response.getAll("x-note"), names.filter((name) => /^(set-cookie|x-note)$/i.test(name))];
      };
      const names = ["Set-Cookie", "Set-Cookie", "X-Note", "X-Note"];
      assert.deepEqual(await fields({}), [200, ["a=1", "b=2"], ["one", "two"], names]);
      assert.equal(requests.length, 1);
      assert.deepEqual(await fields({ cache: "no-cache" }), [200, ["a=1", "b=2"], ["three", "four"], names]);
      assert.equal(requests.length, 2);
      assert.deepEqual(await fields({}), [200, ["a=1", "b=2"], ["three", "four"], names]);
      assert.equal(requests.length, 2);
    });
  }

  it("gives the jar only the cookies of the 304 itself, not those of the stored response again", { timeout: 2000 }, async (t) => {
    let update: http.OutgoingHttpHeaders = {};
    const { session } = await setup(
      t,
      (req, res) => {
        if (req.url === "/login") res.writeHead(200, { "set-cookie": ["a=new", "b=new"] });
        else if (req.headers["if-none-match"]) res.writeHead(304, update);
        else res.writeHead(200, { etag: '"1"', "cache-control": "max-age=0", "set-cookie": ["a=old", "b=old"] });
        res.end();
      },
      { cacheConfig: {}, cookieJar: true },
    );
    const jar = () =>
      session
        .getCookies()!
        .all()
        .map(({ name, value }) => `${name}=${value}`)
        .sort();
    await session.get("page");
    assert.deepEqual(jar(), ["a=old", "b=old"]);
    await session.get("login");
    assert.equal((await session.get("page")).status, 200);
    assert.deepEqual(jar(), ["a=new", "b=new"]);
    update = { "set-cookie": "b=304" };
    assert.equal((await session.get("page")).status, 200);
    assert.deepEqual(jar(), ["a=new", "b=304"]);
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

describe("Integration: session proxy", () => {
  /** Use only these proxy variables until the test ends. */
  function setProxyEnv(t: TestContext, variables: Record<string, string>): void {
    const saved = { ...process.env };
    t.after(() => {
      for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key];
      Object.assign(process.env, saved);
    });
    for (const key of Object.keys(process.env)) if (/^(https?|all|no)_proxy$/i.test(key)) delete process.env[key];
    Object.assign(process.env, variables);
  }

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
    ["goes direct to a NO_PROXY host after a redirect", "localhost", "127.0.0.1", false, ["localhost"]],
    ["is used for a redirect after a NO_PROXY host", "127.0.0.1", "localhost", false, ["localhost"]],
    ["is the proxy option for every redirect target", "localhost", "127.0.0.1", true, ["localhost", "127.0.0.1"]],
  ] as const) {
    it(name, { timeout: 2000 }, async (t) => {
      const proxy = await startProxy(t);
      const { session, base } = await setup(t, (req, res) => {
        if (req.url === "/start") res.writeHead(302, { location: `${base.replace("127.0.0.1", to)}end` });
        res.end("end");
      });
      setProxyEnv(t, { HTTP_PROXY: proxy.url, NO_PROXY: "127.0.0.1" });
      const response = await session.get(`${base.replace("127.0.0.1", from)}start`, { dnsFamily: 4, ...(useOption ? { proxy: proxy.url } : {}) });
      assert.equal(response.text(), "end");
      assert.deepEqual(proxy.hosts, expected);
    });
  }

  for (const entry of ["::1", "[::1]", "0:0:0:0:0:0:0:1", "fe80::1%eth0,::1"]) {
    it(`is not used for an IPv6 address that NO_PROXY lists as ${entry}`, { timeout: 2000 }, async (t) => {
      const proxy = await startProxy(t);
      const { session } = await setup(t, () => {});
      const server = http.createServer((_req, res) => void res.end("direct"));
      server.listen(0, "::1");
      await once(server, "listening");
      t.after(() => {
        server.close();
        server.closeAllConnections();
      });
      setProxyEnv(t, { HTTP_PROXY: proxy.url, NO_PROXY: entry });
      assert.equal((await session.get(`http://[::1]:${(server.address() as AddressInfo).port}/`)).text(), "direct");
      assert.deepEqual(proxy.hosts, []);
    });
  }

  for (const [url, port] of [
    ["http://127.0.0.1:80", 80],
    ["http://127.0.0.1", 8080],
    ["https://127.0.0.1", 443],
    ["socks5://127.0.0.1:80", 80],
  ] as const) {
    it(`is reached on port ${port} for ${url}`, { timeout: 2000 }, async (t) => {
      const { session } = await setup(t, () => {});
      const { mock } = t.mock.method(net.Socket.prototype, "connect", function (this: net.Socket) {
        return this.destroy(new Error("no connection in this test"));
      });
      await assert.rejects(session.get("page", { proxy: url }), { name: "ProxyError" });
      const [target] = mock.calls.map((call) => (call.arguments as unknown[]).flat().find((part) => part instanceof Object && "port" in part));
      assert.equal((target as { port: number }).port, port);
    });
  }

  it("is not used for a NO_PROXY host that an interceptor chooses", { timeout: 2000 }, async (t) => {
    const proxy = await startProxy(t);
    const { session, base } = await setup(t, (_req, res) => void res.end("direct"));
    setProxyEnv(t, { HTTP_PROXY: proxy.url, NO_PROXY: "127.0.0.1" });
    session.onRequest((req) => ({ ...req, url: base }));
    assert.equal((await session.get(base.replace("127.0.0.1", "proxied.test"))).text(), "direct");
    assert.deepEqual(proxy.hosts, []);
  });

  it("gives a cached redirect target the route that it came over", { timeout: 2000 }, async (t) => {
    const proxy = await startProxy(t);
    const { session, base, requests } = await setup(
      t,
      (req, res, body) => {
        if (req.url === "/end") return cacheable(req, res, body);
        res.writeHead(302, { location: `${base}end`, "cache-control": "no-store" });
        res.end();
      },
      { cacheConfig: {} },
    );
    setProxyEnv(t, { HTTP_PROXY: proxy.url, NO_PROXY: "127.0.0.1" });
    await session.get(`${base.replace("127.0.0.1", "proxied.test")}start`);
    assert.equal((await session.get("end", { cache: "only-if-cached" })).text(), "ok");
    assert.equal((await session.get("end", { cache: "only-if-cached", proxy: proxy.url })).status, 504);
    assert.deepEqual([requests, proxy.hosts], [["GET /start", "GET /end"], ["proxied.test"]]);
  });

  it("does not share its connections with other proxies, other credentials or direct requests", { timeout: 2000 }, async (t) => {
    const proxies = [await startProxy(t), await startProxy(t)];
    let connections = 0;
    const { session } = await setup(t, (req, res) => {
      if (req.socket.bytesWritten === 0) connections++;
      res.end("ok");
    });
    const [a, b] = proxies.map(({ url }) => url);
    const counts = [];
    for (const options of [{}, { proxy: a }, { proxy: b }, { proxy: b, proxyAuth: ["u", "one"] }, { proxy: b, proxyAuth: ["u", "two"] }, { proxy: b, proxyAuth: ["u", "two"] }, {}] as RequestOptions[]) {
      assert.equal((await session.get("", options)).text(), "ok");
      counts.push([connections, ...proxies.map(({ hosts }) => hosts.length)].join());
    }
    assert.deepEqual(counts, ["1,0,0", "2,1,0", "3,1,1", "4,1,2", "5,1,3", "5,1,3", "5,1,3"]);
  });
});
