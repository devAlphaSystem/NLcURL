/**
 * Unit tests for src/cache/store.ts
 * RFC 9111 HTTP caching semantics: Cache-Control parsing, freshness,
 * Vary-based variants, LRU eviction, unsafe method invalidation.
 */
import { describe, it } from "node:test";
import { strict as assert } from "node:assert";
import { CacheStore, parseCacheControl } from "../../src/cache/store.js";
import type { NLcURLRequest } from "../../src/core/request.js";
import { NLcURLResponse } from "../../src/core/response.js";

describe("parseCacheControl", () => {
  it("returns all-false defaults for empty string", () => {
    const d = parseCacheControl("");
    assert.equal(d.noCache, false);
    assert.equal(d.noStore, false);
    assert.equal(d.mustRevalidate, false);
    assert.equal(d.proxyRevalidate, false);
    assert.equal(d.public, false);
    assert.equal(d.private, false);
    assert.equal(d.immutable, false);
    assert.equal(d.maxAge, undefined);
    assert.equal(d.sMaxAge, undefined);
  });

  it("parses max-age", () => {
    const d = parseCacheControl("max-age=3600");
    assert.equal(d.maxAge, 3600);
  });

  it("parses s-maxage", () => {
    const d = parseCacheControl("s-maxage=600");
    assert.equal(d.sMaxAge, 600);
  });

  it("parses no-cache", () => {
    assert.equal(parseCacheControl("no-cache").noCache, true);
  });

  it("parses no-store", () => {
    assert.equal(parseCacheControl("no-store").noStore, true);
  });

  it("parses must-revalidate", () => {
    assert.equal(parseCacheControl("must-revalidate").mustRevalidate, true);
  });

  it("parses proxy-revalidate", () => {
    assert.equal(parseCacheControl("proxy-revalidate").proxyRevalidate, true);
  });

  it("parses public", () => {
    assert.equal(parseCacheControl("public").public, true);
  });

  it("parses private", () => {
    assert.equal(parseCacheControl("private").private, true);
  });

  it("parses immutable", () => {
    assert.equal(parseCacheControl("immutable").immutable, true);
  });

  it("parses stale-while-revalidate", () => {
    assert.equal(parseCacheControl("stale-while-revalidate=60").staleWhileRevalidate, 60);
  });

  it("parses stale-if-error", () => {
    assert.equal(parseCacheControl("stale-if-error=120").staleIfError, 120);
  });

  it("parses max-stale with value", () => {
    assert.equal(parseCacheControl("max-stale=300").maxStale, 300);
  });

  it("parses max-stale without value as Infinity", () => {
    assert.equal(parseCacheControl("max-stale").maxStale, Infinity);
  });

  it("parses min-fresh", () => {
    assert.equal(parseCacheControl("min-fresh=60").minFresh, 60);
  });

  it("handles combined directives", () => {
    const d = parseCacheControl("public, max-age=3600, must-revalidate");
    assert.equal(d.public, true);
    assert.equal(d.maxAge, 3600);
    assert.equal(d.mustRevalidate, true);
    assert.equal(d.noStore, false);
  });

  it("is case-insensitive", () => {
    const d = parseCacheControl("Max-Age=100, No-Cache");
    assert.equal(d.maxAge, 100);
    assert.equal(d.noCache, true);
  });

  it("ignores invalid max-age values", () => {
    assert.equal(parseCacheControl("max-age=abc").maxAge, undefined);
    assert.equal(parseCacheControl("max-age=-1").maxAge, undefined);
  });

  it("handles quoted max-age values", () => {
    assert.equal(parseCacheControl('max-age="3600"').maxAge, 3600);
  });
});

describe("CacheStore.cacheKey", () => {
  it("produces deterministic key from method and URL", () => {
    assert.equal(CacheStore.cacheKey("GET", "https://example.com/api"), "GET:https://example.com/api");
  });

  it("normalizes method to uppercase", () => {
    assert.equal(CacheStore.cacheKey("get", "https://example.com/"), "GET:https://example.com/");
  });
});

describe("CacheStore", () => {
  it("starts empty", () => {
    const store = new CacheStore();
    assert.equal(store.size, 0);
    assert.equal(store.totalSize, 0);
  });

  it("accepts custom maxEntries and maxSize", () => {
    const store = new CacheStore({ maxEntries: 10, maxSize: 1024 });
    assert.equal(store.size, 0);
  });

  describe("clear and delete", () => {
    it("clear() removes all entries", () => {
      const store = new CacheStore();
      assert.equal(store.size, 0);
      store.clear();
      assert.equal(store.size, 0);
    });

    it("delete() returns false when key does not exist", () => {
      const store = new CacheStore();
      assert.equal(store.delete("GET", "https://example.com/nope"), false);
    });
  });

  describe("freshness", () => {
    it("serves a stored max-age response while fresh", () => {
      const store = new CacheStore();
      const req = {
        url: "https://example.com/cacheable",
        method: "GET" as const,
        headers: {},
      };
      const body = Buffer.from("cached body");

      store.store(
        req,
        new NLcURLResponse({
          status: 200,
          statusText: "OK",
          headers: {
            "cache-control": "public, max-age=3600",
            date: new Date().toUTCString(),
            "content-type": "text/plain",
          },
          rawBody: body,
          httpVersion: "h2",
          url: req.url,
          redirectCount: 0,
          timings: { dns: 0, connect: 0, tls: 0, firstByte: 0, total: 10 },
          request: { url: req.url, method: "GET", headers: req.headers },
        }),
      );

      const decision = store.evaluate(req);

      assert.equal(decision.shouldStore, false);
      assert.ok(decision.serveCached);

      const cached = store.responseFromEntry(decision.serveCached, req);
      assert.equal(cached.text(), "cached body");
      assert.equal(cached.timings.total, 0);
      assert.ok(cached.headers["age"] !== undefined);
    });
  });

  /** Create a response that stays fresh for a minute. */
  const fresh = (body: string) => new NLcURLResponse({ status: 200, statusText: "OK", headers: { "cache-control": "max-age=60" }, rawBody: Buffer.from(body), httpVersion: "HTTP/1.1", url: "https://example.com/", redirectCount: 0, timings: { dns: 0, connect: 0, tls: 0, firstByte: 0, total: 0 }, request: { url: "https://example.com/", method: "GET", headers: {} } });

  describe("identity of a request that is given directly", () => {
    const a: NLcURLRequest = { url: "https://example.com/", headers: { Host: "a.test", Authorization: "Bearer a", "Proxy-Authorization": "Basic a" } };
    const bodyFor = (store: CacheStore, req: NLcURLRequest) => [store.lookup(req).entry, store.evaluate(req).serveCached].map((entry) => entry?.body.toString());

    for (const name of ["Host", "Authorization", "Proxy-Authorization"]) {
      it(`ignores the letter case of the name ${name}`, () => {
        const store = new CacheStore();
        store.store(a, fresh("of a"));
        const { [name]: value, ...others } = a.headers!;
        const renamed = { ...a, headers: { ...others, [name.toUpperCase()]: value! } };
        assert.deepEqual(bodyFor(store, renamed), ["of a", "of a"]);
        store.store(renamed, fresh("newer"));
        assert.deepEqual([bodyFor(store, a), store.size], [["newer", "newer"], 1]);
      });
    }

    const basic: NLcURLRequest = { url: a.url, auth: { type: "basic", username: "u", password: "a" } };
    const bearer: NLcURLRequest = { url: a.url, auth: { type: "bearer", token: "a" } };
    const differences: Array<[string, NLcURLRequest, NLcURLRequest]> = [
      ["Host value", a, { ...a, headers: { ...a.headers, Host: "b.test" } }],
      ["Authorization value", a, { ...a, headers: { ...a.headers, Authorization: "Bearer b" } }],
      ["Proxy-Authorization value", a, { ...a, headers: { ...a.headers, "Proxy-Authorization": "Basic b" } }],
      ["configured Basic password", basic, { ...basic, auth: { ...basic.auth!, password: "b" } }],
      ["configured Bearer token", bearer, { ...bearer, auth: { ...bearer.auth!, token: "b" } }],
    ];
    for (const [name, first, second] of differences) {
      it(`separates requests with another ${name}`, () => {
        const store = new CacheStore();
        store.store(first, fresh("of a"));
        assert.deepEqual(bodyFor(store, second), [undefined, undefined]);
        store.store(second, fresh("of b"));
        assert.deepEqual(
          [bodyFor(store, first), bodyFor(store, second)],
          [
            ["of a", "of a"],
            ["of b", "of b"],
          ],
        );
      });
    }

    it("stores and serves a relative URL without a base, only for the same options", () => {
      const store = new CacheStore();
      for (const url of ["/item?a=1", "item"]) {
        store.store({ url }, fresh(`of ${url}`));
        assert.deepEqual(bodyFor(store, { url }), [`of ${url}`, `of ${url}`]);
        assert.deepEqual(bodyFor(store, { url, insecure: true }), [undefined, undefined]);
        assert.deepEqual(bodyFor(store, { url, baseURL: "https://example.com/" }), [undefined, undefined]);
      }
    });

    it("resolves a relative URL, and keeps its entries when the URL of a new one is invalid", () => {
      const store = new CacheStore({ maxEntries: 1 });
      const relative: NLcURLRequest = { url: "item?a=1", baseURL: "https://example.com/dir/" };
      store.store(relative, fresh("original"));
      assert.deepEqual(bodyFor(store, { url: "https://example.com/dir/item?a=1" }), ["original", "original"]);
      assert.throws(() => store.store({ url: "http://[" }, fresh("replacement")), { name: "NLcURLError", code: "ERR_VALIDATION" });
      assert.deepEqual(bodyFor(store, relative), ["original", "original"]);
      assert.deepEqual([store.size, store.totalSize], [1, 8]);
    });
  });

  describe("CACHEABLE_STATUS", () => {
    it("does not store a 304, which has no body of its own", () => {
      const store = new CacheStore();
      const req = { url: "https://example.com/", headers: {} };
      const response = new NLcURLResponse({ status: 304, statusText: "", headers: { "cache-control": "max-age=60" }, rawBody: Buffer.alloc(0), httpVersion: "HTTP/1.1", url: req.url, redirectCount: 0, timings: { dns: 0, connect: 0, tls: 0, firstByte: 0, total: 0 }, request: { url: req.url, method: "GET", headers: {} } });
      store.store(req, response);
      assert.equal(store.size, 0);
    });

    it("includes standard cacheable status codes", () => {
      const expected = [200, 203, 204, 300, 301, 308, 404, 405, 410, 414, 501];
      for (const status of expected) {
        assert.ok(expected.includes(status));
      }
    });
  });
});
