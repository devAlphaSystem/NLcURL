/**
 * Unit tests for src/utils/connection-key.ts
 * Requests share a connection only when every option that decides about security or route is equal. Cached responses also need equal credentials.
 */
import { describe, it } from "node:test";
import { strict as assert } from "node:assert";
import type { NLcURLRequest } from "../../src/core/request.js";
import { cacheIdentity, snapshotOptions, transportKey } from "../../src/utils/connection-key.js";

const base = (): NLcURLRequest => ({
  url: "https://example.test/a",
  headers: { host: "example.test", authorization: "Bearer a" },
  tls: { ca: ["ca 1", Buffer.from("ca 2")], crl: Buffer.from("crl"), pinnedPublicKey: ["pin 1", "pin 2"], cert: "cert", key: Buffer.from("key"), passphrase: "pass", pfx: Buffer.from("pfx") },
  proxy: "http://user@proxy.test:1",
  proxyAuth: ["u", "p"],
  dns: { httpsRR: true, doh: { server: "https://dns.test/", method: "POST", timeout: 1, bootstrap: true, cache: { maxEntries: 1, minTTL: 1, maxTTL: 1, pinning: true } } },
  ech: { enabled: true, echConfigList: Buffer.from("ech"), grease: true, maxRetries: 1 },
  impersonate: "chrome136",
  ja3: "ja3",
  akamai: "akamai",
  headerOrder: ["a", "b"],
  dnsFamily: 4,
  httpVersion: "2",
});

/** Change one nested value of the base request. */
function changed(path: string, value: unknown): NLcURLRequest {
  const request = base();
  const names = path.split(".");
  const last = names.pop()!;
  const target = names.reduce((object, name) => object[name] as Record<string, unknown>, request as unknown as Record<string, unknown>);
  target[last] = value;
  return request;
}

describe("transportKey", () => {
  const differences: Array<[string, unknown]> = [
    ["url", "http://example.test/a"],
    ["url", "https://other.test/a"],
    ["url", "https://example.test:444/a"],
    ["headers.host", "other.test"],
    ["stealth", true],
    ["insecure", true],
    ["tls", undefined],
    ["tls.ca", ["ca 1", Buffer.from("ca 3")]],
    ["tls.ca", ["ca 1ca 2"]],
    ["tls.ca", [Buffer.from("ca 2"), "ca 1"]],
    ["tls.crl", Buffer.from("crm")],
    ["tls.pinnedPublicKey", []],
    ["tls.pinnedPublicKey", ["pin 1", "pin 3"]],
    ["tls.cert", undefined],
    ["tls.cert", ""],
    ["tls.key", Buffer.from("kez")],
    ["tls.passphrase", "other"],
    ["tls.pfx", Buffer.from("pfy")],
    ["proxy", undefined],
    ["proxy", "http://other@proxy.test:1"],
    ["proxyAuth", undefined],
    ["proxyAuth", ["u", "q"]],
    ["dnsFamily", 6],
    ["blockPrivateIPs", true],
    ["blockDangerousPorts", true],
    ["dns.httpsRR", false],
    ["dns.doh", undefined],
    ["dns.doh.server", "https://other.test/"],
    ["dns.doh.method", "GET"],
    ["dns.doh.timeout", 2],
    ["dns.doh.bootstrap", false],
    ["dns.doh.cache.maxEntries", 2],
    ["dns.doh.cache.minTTL", 2],
    ["dns.doh.cache.maxTTL", 2],
    ["dns.doh.cache.pinning", false],
    ["ech.enabled", false],
    ["ech.echConfigList", Buffer.from("eci")],
    ["ech.grease", false],
    ["ech.maxRetries", 2],
    ["httpVersion", undefined],
    ["httpVersion", "1.1"],
    ["impersonate", undefined],
    ["impersonate", "firefox138"],
    ["ja3", "other"],
    ["akamai", "other"],
    ["headerOrder", ["b", "a"]],
  ];

  it("is different for each option that decides about security, route or identity", () => {
    const keys = [base(), ...differences.map(([path, value]) => changed(path, value))].map((request) => transportKey(request));
    for (const [index, [path]] of differences.entries()) assert.equal(keys.indexOf(keys[index + 1]!), index + 1, `${path} (case ${index})`);
  });

  const same: Array<[string, unknown]> = [
    ["url", "https://example.test:443/b?c=d"],
    ["ech.echConfigList", Buffer.from("ech").toString("base64")],
    ["impersonate", "Chrome_136"],
    ["insecure", false],
    ["method", "POST"],
    ["body", "body"],
    ["headers.cookie", "a=1"],
    ["timeout", 5],
    ["cache", "no-store"],
  ];
  for (const [path, value] of same) {
    it(`is equal with ${path} as ${JSON.stringify(value)}`, () => {
      assert.equal(transportKey(changed(path, value)), transportKey(base()));
    });
  }

  it("does not depend on the order of the properties", () => {
    const reversed = (object: object): object => Object.fromEntries(Object.entries(object).reverse());
    const { tls, dns, ech, ...rest } = base();
    assert.equal(transportKey(reversed({ ...rest, tls: reversed(tls!), dns: reversed(dns!), ech: reversed(ech!) }) as NLcURLRequest), transportKey(base()));
  });

  const tokens = ["NTLM a", "NTLM A", "NTLM b", "Negotiate a", "Negotiate b"];
  const logins = (["ntlm", "negotiate"] as const).flatMap((type) => ["a", "b"].map((token) => ({ type, token })));
  const withHeader = (name: string, value: string) => transportKey({ url: "https://example.test/", headers: { [name]: value } });
  for (const name of ["authorization", "proxy-authorization"]) {
    it(`ignores the credentials in ${name}`, () => {
      const plain = transportKey({ url: "https://example.test/" });
      for (const value of ["Bearer a", "AWS4-HMAC-SHA256 Credential=id/1, Signature=1", ...tokens]) assert.equal(withHeader(name, value), plain, value);
    });
  }

  it("ignores configured credentials", () => {
    const withAuth = (auth?: NLcURLRequest["auth"]) => transportKey({ url: "https://example.test/", auth });
    for (const auth of [{ type: "bearer", token: "a" } as const, ...logins]) assert.equal(withAuth(auth), withAuth(), `${auth.type} ${auth.token}`);
  });

  it("is not the key of cached responses, which differs for each login", () => {
    const requests: NLcURLRequest[] = [{ url: "https://example.test/" }];
    for (const name of ["authorization", "proxy-authorization"]) requests.push(...tokens.map((value) => ({ url: "https://example.test/", headers: { [name]: value } })));
    requests.push(...logins.map((auth) => ({ url: "https://example.test/", auth })));
    assert.equal(new Set(requests.map(cacheIdentity)).size, 15);
  });
});

describe("cacheIdentity", () => {
  it("is different for each credential and for each option of the connection", () => {
    const requests = [base(), changed("headers.authorization", "Bearer b"), changed("headers.proxy-authorization", "Basic b"), changed("insecure", true), changed("tls.cert", "other")];
    assert.equal(new Set(requests.map(cacheIdentity)).size, 5);
    assert.equal(cacheIdentity(changed("headers.cookie", "a=1")), cacheIdentity(base()));
  });

  it("uses the configured Digest and SigV4 credentials, not the header that changes with each request", () => {
    const withAuth = (auth: NLcURLRequest["auth"], authorization?: string) => cacheIdentity({ url: "https://example.test/", auth, headers: authorization ? { authorization } : {} });
    const digest = { type: "digest", username: "u", password: "p" } as const;
    assert.equal(withAuth(digest, 'Digest username="u", realm="r", nonce="2"'), withAuth(digest));
    assert.notEqual(withAuth({ ...digest, password: "q" }), withAuth(digest));
    assert.notEqual(withAuth(digest, "Bearer a"), withAuth(digest));
    const aws = { type: "aws-sigv4", awsAccessKeyId: "id", awsSecretKey: "s", awsRegion: "r", awsService: "x" } as const;
    assert.equal(withAuth(aws, "AWS4-HMAC-SHA256 Credential=id/1, Signature=1"), withAuth(aws, "AWS4-HMAC-SHA256 Credential=id/2, Signature=2"));
  });
});

describe("snapshotOptions", () => {
  it("keeps the values when the caller changes the originals", () => {
    const request = base();
    const copy = { ...request, ...snapshotOptions(request) };
    (request.tls!.ca as Buffer[])[1]!.fill(0);
    (request.tls!.pinnedPublicKey as string[]).pop();
    (request.tls!.key as Buffer).fill(0);
    (request.ech!.echConfigList as Buffer).fill(0);
    request.proxyAuth![1] = "changed";
    request.dns!.doh!.cache!.maxTTL = 9;
    assert.notEqual(transportKey(request), transportKey(base()));
    assert.equal(transportKey(copy), transportKey(base()));
  });
});
