# Onboarding Guide

Get started with NLcURL — from first request to production integration.

---

## What is NLcURL

NLcURL is a pure TypeScript HTTP client for Node.js that provides:

- **HTTP/1.1 and HTTP/2 support** with automatic protocol negotiation
- **TLS fingerprint impersonation** with 39 browser profiles (Chrome, Firefox, Safari, Edge, Tor)
- **Custom stealth TLS engine** that builds the ClientHello from the browser profile instead of leaving it to OpenSSL
- **Built-in** cookie management, caching, HSTS, connection pooling, a DNS-over-HTTPS resolver, and optional SSRF protection
- **Zero runtime dependencies** — only the built-in modules of Node.js are used

NLcURL is for Node.js programs that need control over their HTTP requests or browser-like TLS and HTTP/2 fingerprints, without external dependencies.

---

## Prerequisites

- **Node.js 18.17.0 or later**
- **TypeScript 5.0+** (optional; the package contains compiled JavaScript and type declarations). TypeScript projects also need `@types/node`.

Verify your Node.js version:

```bash
node --version
# v18.17.0 or higher
```

---

## Installation

```bash
npm install nlcurl
```

No additional system libraries or native modules are required.

The package is an ES module. Use `import` in an `.mjs` file, or in a project with `"type": "module"` in its `package.json`. The examples use top-level `await`, which also needs an ES module. They are TypeScript. In JavaScript, leave out the `!` after `res.body`. `require("nlcurl")` fails with `ERR_PACKAGE_PATH_NOT_EXPORTED`. In CommonJS code, use `await import("nlcurl")` inside an async function.

---

## Your First Request

### Simple GET

```typescript
import { get } from "nlcurl";

const response = await get("https://httpbin.org/get");
console.log(response.status);  // 200
console.log(response.json());  // parsed JSON body
```

### POST with JSON

```typescript
import { post } from "nlcurl";

const response = await post("https://httpbin.org/post", {
  name: "Alice",
  role: "engineer",
});
console.log(response.json());
```

### Using a Session

```typescript
import { createSession } from "nlcurl";

const session = createSession({
  baseURL: "https://api.example.com",
  headers: { "authorization": "Bearer my-token" },
});

const users = await session.get("/users");
const user = await session.post("/users", { name: "Bob" });

// Always close when done to release connection pool resources
session.close();
```

---

## Key Concepts

### One-Shot Functions vs. Sessions

NLcURL provides two ways to make requests:

**One-shot functions** (`request`, `get`, `post`, `put`, `patch`, `del`, `head`) create a temporary session, execute one request, and close it. Use these for isolated requests.

```typescript
import { get } from "nlcurl";
await get("https://example.com");
```

**Sessions** (`createSession`) maintain persistent state: connection pool, cookie jar, cache, HSTS store, and interceptors. Use sessions when making multiple requests. The cache and the HSTS store are off until you set `cacheConfig` and `hsts`.

```typescript
import { createSession } from "nlcurl";
const session = createSession();
await session.get("https://example.com/a");
await session.get("https://example.com/b"); // reuses the connection
session.close();
```

### NLcURLResponse

Every request returns an `NLcURLResponse` object:

```typescript
import { get } from "nlcurl";

const res = await get("https://httpbin.org/get");

res.status;         // HTTP status code (number)
res.ok;             // true if status is 200-299
res.headers;        // response headers (plain object, lower-case names)
res.text();         // body as string
res.json();         // body parsed as JSON
res.rawBody;        // body as Buffer
res.contentType;    // Content-Type header value, or ""
res.timings;        // { dns, connect, tls, firstByte, total } in ms
res.httpVersion;    // Usually "HTTP/1.1" or "h2"
res.url;            // final URL (after redirects)
res.redirectCount;  // number of redirects followed
```

`timings.connect` covers the whole connection setup, including DNS and TLS. `timings.tls` is always 0.

### Error Handling

By default, NLcURL does not throw on non-2xx responses. Check `response.ok` or `response.status`:

```typescript
import { get } from "nlcurl";

const res = await get("https://example.com/maybe-404");
if (!res.ok) {
  console.log(`Request failed: ${res.status}`);
}
```

To throw automatically on non-2xx:

```typescript
import { get, HTTPError } from "nlcurl";

try {
  await get("https://example.com/maybe-404", { throwOnError: true });
} catch (error) {
  if (!(error instanceof HTTPError)) throw error;
  console.log(error.statusCode);
}
```

A connection that breaks before the response is complete can also give an `HTTPError`, with the `statusCode` 0. It does not depend on `throwOnError`.

### Browser Impersonation

NLcURL can send the HTTP/2 settings and headers of a browser, and a TLS handshake that is close to it:

```typescript
import { get } from "nlcurl";

const res = await get("https://example.com", {
  impersonate: "chrome136",
});
```

Adding `stealth: true` activates the custom TLS engine, which builds the ClientHello from the browser profile:

```typescript
import { get } from "nlcurl";

const res = await get("https://example.com", {
  impersonate: "chrome136",
  stealth: true,
});
```

---

## Common Patterns

### API Client with Base URL and Auth

```typescript
import { createSession } from "nlcurl";

const api = createSession({
  baseURL: "https://api.example.com/v2/",
  headers: { "accept": "application/json" },
  auth: { type: "bearer", token: "eyJhbGciOi..." },
  timeout: 10000,
});

const res = await api.get("resources"); // https://api.example.com/v2/resources
const data = res.json();
api.close();
```

`baseURL` is resolved like a link in a web page. Without the slash at its end, or with `/resources` as the path, the request goes to `https://api.example.com/resources`.

### Scraper with Fingerprint Impersonation

```typescript
import { createSession } from "nlcurl";

const session = createSession({
  impersonate: "chrome136",
  stealth: true,
  followRedirects: true,
});

const page = await session.get("https://example.com");
console.log(page.text());
session.close();
```

### Retry on Failure

```typescript
import { createSession } from "nlcurl";

const session = createSession({
  retry: { count: 3, delay: 1000, backoff: "exponential" },
});

await session.get("https://unstable-api.example.com/data");
session.close();
```

With these settings, NLcURL retries after the status 429, 500, 502, 503 or 504, after a TLS error and after a response timeout. This applies to every method, so a POST can be sent more than once. A refused connection and a broken HTTP/1.1 response are not retried unless you set `retryOn`. See [Retry Options](configuration.md#retry-options).

### Download a File

```typescript
import { request } from "nlcurl";
import { createWriteStream } from "node:fs";
import { pipeline } from "node:stream/promises";

const res = await request({ url: "https://example.com/file.zip", stream: true });
await pipeline(res.body!, createWriteStream("file.zip"));
```

If the connection ends too early, `pipeline()` rejects and the file is incomplete. See [Memory Usage](#memory-usage) for large files.

### Using a Proxy

```typescript
import { get } from "nlcurl";

await get("https://example.com", {
  proxy: "socks5://127.0.0.1:1080",
});
```

If the proxy needs a login, set `proxyAuth: ["user", "password"]`. A login in the proxy URL is not used. Without the `proxy` option, the proxy comes from `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY`.

### Outbound Request Safety

```typescript
import { createSession } from "nlcurl";

const session = createSession({
  blockPrivateIPs: true,
  blockDangerousPorts: true,
});

await session.get("https://api.example.com/data");
session.close();
```

`blockPrivateIPs` refuses URLs with an IP address in the ranges listed in [Security Options](configuration.md#security-options), and hostnames whose DNS results contain only such addresses. With a proxy, it checks only literal IP addresses, because the proxy resolves the hostnames. `blockDangerousPorts` refuses URLs with an explicit port from a built-in list of ports that browsers also block.

---

## Browser Impersonation Guide

### How It Works

Real browsers produce unique TLS and HTTP/2 fingerprints based on their cipher suites, extensions, settings, and header ordering. Anti-bot systems use these fingerprints (JA3, JA4, Akamai) to distinguish automated clients from real browsers.

NLcURL ships 39 browser profiles with TLS parameters, HTTP/2 settings, and headers in the order of the browser. When `impersonate` is set, NLcURL sends the HTTP/2 settings and the headers of the profile. How closely the TLS handshake follows the profile depends on the mode.

### Standard vs. Stealth Mode

**Standard mode** (`stealth: false`, the default) uses Node.js built-in `tls.connect` with the cipher suites, signature algorithms and ALPN of the profile. OpenSSL decides on the extensions, their order and the order of the TLS 1.3 cipher suites, and it sends no GREASE values. The JA3 and JA4 fingerprints are therefore not those of the browser.

**Stealth mode** (`stealth: true`) activates NLcURL's custom TLS engine, which builds the ClientHello from the profile: cipher suites, extensions in their order, and GREASE values. Its JA3 hash is the one that `ja3Hash()` returns for the profile, unless `httpVersion: "1.1"`, an ECH configuration or an IP address in the URL changes the extensions. Some details still differ from the real browser, such as the key shares of Chrome 124 and later. Stealth mode uses more CPU. Without `impersonate`, it uses the latest Chrome profile for the TLS handshake.

The stealth engine supports TLS 1.3 and TLS 1.2 servers, including Extended Master Secret negotiation (RFC 7627). With TLS 1.2, the server must support an ECDHE cipher suite with AES-GCM or ChaCha20-Poly1305. For `http://` URLs, `stealth` has no effect.

The stealth engine trusts only the root certificates that are bundled with Node.js. It does not use `tls.ca`, `tls.cert`, `tls.key` or `tls.pfx`, and it refuses `tls.crl`. Use the standard mode for servers with a private CA or with client certificates.

### Choosing a Profile

Use the latest version of the browser you want to impersonate:

```typescript
import { get } from "nlcurl";

// Latest Chrome (recommended for general use)
await get("https://example.com", { impersonate: "chromeLatest" });

// Specific Chrome version
await get("https://example.com", { impersonate: "chrome136" });

// Firefox
await get("https://example.com", { impersonate: "firefox138" });

// Safari
await get("https://example.com", { impersonate: "safari182" });

// Tor Browser
await get("https://example.com", { impersonate: "tor_latest" });
```

Available browser families: `chrome` (99, 100, 101, 104, 107, 110, 116, 119, 120, 123, 124, 126, 127, 131, 133, 136), `firefox` (133, 134, 135, 136, 137, 138), `safari` (153, 155, 160, 165, 170, 174, 175, 180, 182), `edge` (99, 101, 126, 131, 136), and `tor` (133, 140, 145). A profile name is the family followed by the number, for example `safari182` for Safari 18.2. Each family also has `*_latest` and generic aliases. Letter case, dashes, underscores and spaces in a name are ignored, but dots are not.

`listProfiles()` returns the names. An unknown name fails with `NLcURLError [ERR_UNKNOWN_PROFILE]`.

---

## Migrating from Other Libraries

### From node-fetch / native fetch

Before (`fetch`):

```typescript
const res = await fetch("https://httpbin.org/post", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ key: "value" }),
});
const data = await res.json();
```

After (NLcURL):

```typescript
import { post } from "nlcurl";

const res = await post("https://httpbin.org/post", { key: "value" });
const data = res.json(); // synchronous — body is already buffered
```

Key differences:
- `json()` and `text()` are synchronous (body is fully buffered by default)
- Pass objects directly as body — automatic JSON serialization
- Native `FormData`, `Blob` and `File` bodies work as in `fetch`
- Use `{ stream: true }` for streaming bodies. `res.body` is then a Node.js `Readable`, not a web `ReadableStream`
- `res.headers` is a plain object with lower-case names. Use `res.headers["content-type"]` instead of `res.headers.get("content-type")`
- Pass request headers as a plain object. A `Headers` object is refused with `ERR_VALIDATION`, so convert it with `Object.fromEntries(headers)`
- Without `impersonate`, NLcURL does not send several default headers of `fetch`, such as `user-agent` and `accept`, so set them yourself if the server needs them
- Use `followRedirects: false` instead of `redirect: "manual"`
- A session stores cookies and sends them back. `cookieJar: false` turns this off
- A failed connection does not give `TypeError: fetch failed`. See [Troubleshooting](#troubleshooting) for the errors

### From axios

Before (axios):

```typescript
import axios from "axios";

const { data } = await axios.get("https://httpbin.org/get");
```

After (NLcURL):

```typescript
import { get } from "nlcurl";

const res = await get("https://httpbin.org/get");
const data = res.json();
```

Key differences:
- The body is not parsed for you. Call `res.json()` instead of reading `data`
- Use `throwOnError: true` for axios-like error throwing behavior. The `HTTPError` has the `statusCode`, but not the response. If you need the body of an error response, check `res.ok` instead
- Session concept is similar to axios instances, but `baseURL` is resolved like a link and not joined with the path. See [API Client with Base URL and Auth](#api-client-with-base-url-and-auth)

---

## Troubleshooting

The errors are written as `class [code]: message`. In your code, read `error.name`, `error.code` and `error.message`.

### Connection Refused / ECONNREFUSED

```
Error [ECONNREFUSED]: connect ECONNREFUSED 127.0.0.1:3000
```

The target server is not accepting connections. Verify the URL, port, and that the server is running. This is the error of Node.js and not an `NLcURLError`, so check `error.code`.

If using a proxy, verify the proxy is reachable. The error is then a `ProxyError [ERR_PROXY]` with the same text in its message.

### Blocked Address

```
NLcURLError [ERR_BLOCKED_ADDRESS]: Blocked connection to "localhost": all resolved addresses are private/reserved (SSRF protection)
NLcURLError [ERR_VALIDATION]: Request to private/reserved IP address 127.0.0.1 is blocked
```

This happens when `blockPrivateIPs` is enabled. The first error means that DNS resolves the hostname only to private/reserved addresses, the second that the URL contains such an address. Use this option for untrusted URLs; disable it only when intentionally connecting to internal services.

### TLS Handshake Failure

```
TLSError [ERR_TLS]: unable to verify the first certificate ...
TLSError [ERR_TLS]: Certificate chain does not terminate at a trusted root CA
TLSError [ERR_TLS]: Certificate hostname mismatch: expected example.com
TLSError [ERR_TLS]: Unsupported TLS 1.2 cipher suite: 0xc00a
```

- If the server has a self-signed certificate or a private CA, supply the CA certificate via `tls.ca`. This also applies behind a corporate proxy that intercepts TLS.
- `Certificate chain does not terminate at a trusted root CA` is the same problem with `stealth: true`. The stealth engine does not use `tls.ca`, so disable stealth for this server.
- `Certificate hostname mismatch` comes from the stealth engine. The certificate must have the hostname in its subject alternative names, because the stealth engine does not use the common name. Issue the certificate with a subject alternative name. If it has only a common name, the standard mode accepts it.
- If using `stealth: true`, the target server may not support the cipher suites in the chosen profile. Try a different profile or disable stealth.
- If the server only supports TLS 1.2, the stealth engine handles the downgrade automatically. `Unsupported TLS 1.2 cipher suite` means that the server chose an older cipher suite that only the standard mode supports.
- If using client certificates (mTLS), do not use `stealth: true`, and verify the cert and key files are valid. A TLS 1.3 server refuses a client certificate after the handshake, so the error can be an `HTTPError` with the TLS alert in its message.

### Timeout Errors

```
TimeoutError [ERR_TIMEOUT]: Response timed out
```

Increase the timeout value. The error shows where the delay occurs:

| Phase | Error |
|---|---|
| TCP connection | `Error [ETIMEDOUT]: TCP connection timed out` |
| TLS handshake | `TLSError [ERR_TLS]: TLS handshake timed out` |
| Response | `TimeoutError [ERR_TIMEOUT]: Response timed out`, or `HTTP/2 request timed out` |
| Wait for a connection | `TimeoutError [ERR_TIMEOUT]: Timed out while waiting for a free connection` |

Each phase can have its own limit:

```typescript
import { get } from "nlcurl";

await get("https://example.com", {
  timeout: {
    connect: 10000,
    tls: 10000,
    response: 30000,
  },
});
```

A numeric timeout applies separately to TCP, TLS and the response with its body. It starts again for each redirect and retry, so a request can take longer than its value. `total` replaces `response` and also limits the wait for a connection. To limit a request with all its redirects, pass `signal: AbortSignal.timeout(30000)`. The request then fails with `AbortError [ERR_ABORTED]`. The signal does not cut short a retry delay, a rate limit or an interceptor.

Without a timeout, the TCP connection and the TLS handshake each end after 30 seconds, and the response has no limit.

With `stream: true`, a numeric timeout and `total` also limit the download of the body. For long downloads, set only `connect`, `tls` and `response`.

### Waiting for a Free Connection

```
TimeoutError [ERR_TIMEOUT]: Timed out while waiting for a free connection
```

A session opens at most 6 connections per origin and 64 in total. You cannot change these limits. Over HTTP/1.1, a connection carries one request at a time, and further requests wait. Without a numeric timeout or `total`, they wait without an error. Over HTTP/2, requests with the same connection options share an open connection, and wait when it has no free stream. A new connection takes one request until the settings of the server arrive. Requests that start at the same time before that can open several connections.

- A streamed body that never ends, such as an event stream, keeps its connection. Call `res.body?.destroy()` when you no longer need it.
- Use a separate session for such streams. Each session has its own connections.

### Session Is Closed

```
NLcURLError [ERR_SESSION_CLOSED]: Session is closed
```

The request started after `session.close()`, or it was still waiting for its connection when the session closed. `close()` also ends requests that are already sent. They fail with an `HTTPError` or, over HTTP/2, with a `ProtocolError`. Wait for all requests before you close the session:

```typescript
import { createSession } from "nlcurl";

const session = createSession();
const pages = await Promise.all([
  session.get("https://example.com/a"),
  session.get("https://example.com/b"),
]);
session.close();
```

### Invalid Header Value

```
NLcURLError [ERR_VALIDATION]: HTTP header "x-name" contains characters outside Latin-1
```

HTTP header values can contain only Latin-1 characters. Text in other scripts, emojis and characters such as `€` are refused, also in a token or in a header from an interceptor. Encode the value in the way that the server expects, for example with `encodeURIComponent()`.

### ECH Option Refused

```
NLcURLError [ERR_VALIDATION]: Explicit ECH requires stealth TLS
NLcURLError [ERR_VALIDATION]: Explicit ECH GREASE is not supported
```

`ech.enabled: true` and `ech.echConfigList` work only with `stealth: true`. Remove `ech.grease: true`, because no mode supports it. See [ECH Options](configuration.md#ech-options).

### Too Many Redirects

```
NLcURLError [ERR_MAX_REDIRECTS]: Maximum redirect limit (20) exceeded
```

The server redirects in a loop, or the chain is longer than `maxRedirects`. Many sites set a cookie before they stop redirecting, so check that `cookieJar` is not `false`.

### HTTP 403 / Bot Detection

If a server returns 403 despite impersonation:
- Enable stealth mode: `{ stealth: true }`
- Use a more recent browser profile
- Keep your headers consistent with the profile. It already sends headers such as Accept-Language and, for Chrome and Edge, Sec-Ch-Ua. A header that you set replaces the one from the profile
- Check if the server requires cookies from a prior page visit — use a session for multi-step flows
- Some servers check IP reputation — consider using a proxy

### Memory Usage

For large response bodies, use streaming mode to avoid buffering the entire response in memory:

```typescript
import { request } from "nlcurl";

const res = await request({ url: "https://example.com/large", stream: true });
for await (const chunk of res.body!) {
  // process chunk
}
```

The download does not slow down for a slow reader. Chunks that you have not read yet stay in memory.

Over HTTP/1.1, a body above 128 MiB before decompression fails with `Error: Response body exceeds maximum size`, unless you use `stream: true`. HTTP/2 does not have this limit.
