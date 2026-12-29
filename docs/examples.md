# Examples

Practical usage patterns for NLcURL. All examples use ES module imports. They are TypeScript. In JavaScript, leave out the type syntax, such as the `!` in `response.body!` and `as Error`.

---

## Basic Requests

### GET Request

```typescript
import { get } from "nlcurl";

const response = await get("https://httpbin.org/get");
console.log(response.status);       // 200
console.log(response.ok);           // true
console.log(response.json());       // parsed JSON body
console.log(response.text());       // raw text body
console.log(response.contentType);  // "application/json"
```

### POST with JSON Body

```typescript
import { post } from "nlcurl";

const response = await post("https://httpbin.org/post", {
  name: "Alice",
  age: 30,
});
// Content-Type is automatically set to application/json
```

### POST with Form Data

```typescript
import { post } from "nlcurl";

const response = await post("https://httpbin.org/post",
  new URLSearchParams({ username: "alice", password: "secret" }),
);
// Content-Type: application/x-www-form-urlencoded
```

### PUT, PATCH, DELETE, HEAD

```typescript
import { put, patch, del, head } from "nlcurl";

await put("https://httpbin.org/put", { key: "value" });
await patch("https://httpbin.org/patch", { key: "updated" });
await del("https://httpbin.org/delete");
const headRes = await head("https://httpbin.org/get");
console.log(headRes.headers["content-length"]);
```

### Custom Headers

```typescript
import { get } from "nlcurl";

const response = await get("https://httpbin.org/headers", {
  headers: {
    "x-custom-header": "custom-value",
    "accept": "application/json",
  },
});
```

### Query Parameters

```typescript
import { get } from "nlcurl";

const response = await get("https://httpbin.org/get", {
  params: {
    search: "nlcurl",
    page: 1,
    active: true,
  },
});
// URL becomes: https://httpbin.org/get?search=nlcurl&page=1&active=true
```

---

## Browser Impersonation

### Impersonate Chrome

```typescript
import { get } from "nlcurl";

const response = await get("https://tls.browserleaks.com/json", {
  impersonate: "chrome136",
});
```

### Impersonate with Stealth TLS Engine

```typescript
import { get } from "nlcurl";

// Uses NLcURL's own TLS engine, which builds the ClientHello from the profile
const response = await get("https://example.com", {
  impersonate: "firefox138",
  stealth: true,
});
```

### List Available Profiles

```typescript
import { listProfiles, getProfile } from "nlcurl";

console.log(listProfiles());
// ["chrome100", "chrome101", ..., "tor_latest"]

const profile = getProfile("chrome136");
console.log(profile?.browser);    // "chrome"
console.log(profile?.version);    // "136.0.7103.92"
```

### Impersonate Safari Through a Session

```typescript
import { createSession } from "nlcurl";

const session = createSession({
  impersonate: "safari182",
  stealth: true,
});

const res1 = await session.get("https://example.com/page1");
const res2 = await session.get("https://example.com/page2");
session.close();
```

---

## Sessions and Connection Reuse

### Persistent Session

```typescript
import { createSession } from "nlcurl";

const session = createSession({
  baseURL: "https://api.example.com/v2/",   // Keep the slash at the end
  headers: {
    "authorization": "Bearer my-token",
    "accept": "application/json",
  },
  timeout: 15000,
});

// No slash at the start: "/users" is https://api.example.com/users, without /v2
const users = await session.get("users");
const user = await session.post("users", { name: "Bob" });
const updated = await session.patch("users/1", { name: "Robert" });
await session.delete("users/2");

session.close();
```

### Base URL with Relative Paths

```typescript
import { createSession } from "nlcurl";

const session = createSession({
  baseURL: "https://api.github.com",
  headers: {
    "accept": "application/vnd.github.v3+json",
    "user-agent": "my-app",   // GitHub refuses requests without one
  },
});

// Resolved: https://api.github.com/repos/nodejs/node
const repo = await session.get("/repos/nodejs/node");
session.close();
```

### Close a Session with Open Requests

```typescript
import { createSession } from "nlcurl";

const session = createSession({ baseURL: "https://api.example.com", httpVersion: "1.1" });

// A session opens at most 6 connections to one origin. The other requests wait in line
const requests = Array.from({ length: 100 }, (_, i) => session.get(`/items/${i}`));

setTimeout(() => session.close(), 1000);

for (const result of await Promise.allSettled(requests)) {
  if (result.status === "rejected") {
    // "ERR_SESSION_CLOSED" for a request that was waiting, another code for one in progress
    console.log(result.reason.code);
  }
}
```

---

## Authentication

### Basic Auth

```typescript
import { get } from "nlcurl";

const response = await get("https://httpbin.org/basic-auth/user/pass", {
  auth: { type: "basic", username: "user", password: "pass" },
});
```

### Bearer Token

```typescript
import { get } from "nlcurl";

const response = await get("https://api.example.com/protected", {
  auth: { type: "bearer", token: "eyJhbGciOiJIUzI1NiIsInR..." },
});
```

### Digest Auth

```typescript
import { get } from "nlcurl";

// The session automatically handles the 401 challenge-response flow
const response = await get("https://httpbin.org/digest-auth/auth/user/pass", {
  auth: { type: "digest", username: "user", password: "pass" },
});
```

### AWS SigV4

The `aws-sigv4` type does not send the `x-amz-date` header that it signs, so AWS cannot check the signature. Sign the request with the AWS SDK instead, for example as a presigned URL:

```typescript
import { get } from "nlcurl";

// The signature is in the query, which NLcURL sends unchanged
const response = await get("https://my-bucket.s3.us-east-1.amazonaws.com/key?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=...");
```

---

## Streaming

### Streaming Response

```typescript
import { request } from "nlcurl";

const response = await request({
  url: "https://example.com/large-file.zip",
  stream: true,
});

// response.body is a Readable stream
for await (const chunk of response.body!) {
  process.stdout.write(chunk);
}
```

### Stream to File

```typescript
import { request } from "nlcurl";
import { createWriteStream } from "node:fs";
import { pipeline } from "node:stream/promises";

const response = await request({
  url: "https://example.com/archive.tar.gz",
  stream: true,
});

await pipeline(response.body!, createWriteStream("archive.tar.gz"));
```

If the connection ends too early, `pipeline()` rejects and the file is incomplete. Delete it or download it again.

### Handle an Incomplete Stream

```typescript
import { request } from "nlcurl";

const response = await request({
  url: "https://example.com/large-file.zip",
  stream: true,
  timeout: { connect: 5000, response: 10000 },   // no limit for the body
});

let received = 0;
try {
  for await (const chunk of response.body!) {
    received += chunk.length;
  }
} catch (error) {
  // If the server ends an HTTP/1.1 connection too early, the bytes that arrived come first
  console.log(`Stopped after ${received} bytes: ${(error as Error).message}`);
}
```

A numeric timeout or `total` also limits the body.

### Abort a Streaming Response

```typescript
import { request, AbortError } from "nlcurl";

const controller = new AbortController();

const response = await request({
  url: "https://example.com/live-feed",
  stream: true,
  signal: controller.signal,
});

const timer = setTimeout(() => controller.abort(), 10000);

try {
  for await (const chunk of response.body!) {
    process.stdout.write(chunk);
  }
} catch (error) {
  if (!(error instanceof AbortError)) throw error;
  console.log("Stopped");
} finally {
  clearTimeout(timer);
}
```

To stop inside the loop, use `break`. It also closes the connection.

---

## WebSocket

### Basic WebSocket

```typescript
import { WebSocketClient } from "nlcurl";

const ws = new WebSocketClient("wss://echo.websocket.events");

ws.on("open", () => {
  console.log("Connected");
  ws.sendText("Hello, WebSocket!");
});

ws.on("message", (data, isBinary) => {
  console.log("Received:", isBinary ? data : data.toString());
  ws.close();   // An open socket keeps the program running
});

ws.on("close", (code, reason) => {
  console.log(`Closed: ${code} ${reason}`);
});

ws.on("error", (error) => {
  console.error("Error:", error.message);
});
```

### WebSocket with Impersonation and Compression

```typescript
import { WebSocketClient } from "nlcurl";

const ws = new WebSocketClient("wss://example.com/ws", {
  impersonate: "chrome136",   // Only for TLS. Set a user-agent header yourself
  stealth: true,
  compress: true,       // permessage-deflate
  protocols: ["graphql-ws"],
  headers: {
    "authorization": "Bearer token",
  },
});

ws.on("open", () => {
  ws.sendText(JSON.stringify({
    type: "connection_init",
    payload: {},
  }));
});

ws.on("message", (data) => {
  console.log(data);
  ws.close();
});

ws.on("error", (error) => console.error(error.message));
```

### Cancel a WebSocket That Is Still Connecting

```typescript
import { WebSocketClient } from "nlcurl";

const ws = new WebSocketClient("wss://example.com/ws");

ws.on("error", (error) => console.error(error.message));
ws.on("close", (code) => console.log(code));   // 1006 when it was cancelled
ws.on("open", () => ws.close());   // Connected in time

setTimeout(() => {
  if (ws.state === "connecting") ws.close();
}, 3000);
```

---

## Server-Sent Events

### Parse an SSE Stream

```typescript
import { get, parseSSEStream } from "nlcurl";

const response = await get("https://example.com/events", {
  stream: true,
  headers: { accept: "text/event-stream" },
});

for await (const event of parseSSEStream(response.body!)) {
  console.log(event.event, event.id, event.data);
}
// The loop ends with the stream. Use break to stop earlier
```

### Reconnect Automatically

```typescript
import { createSession, SSEClient } from "nlcurl";

const session = createSession();

const events = new SSEClient("https://example.com/events", {
  maxRetries: 5,
  fetch: async (url, headers) => {
    const response = await session.get(url, {
      headers,
      stream: true,
      timeout: { connect: 5000, response: 10000 },   // no limit for the open stream
    });
    return { status: response.status, headers: response.headers, body: response.body! };
  },
});

events.on("event", (event) => console.log(event.data));
events.on("error", (error) => console.error(error.message));

const timer = setTimeout(() => events.close(), 60000);
events.on("close", () => {
  clearTimeout(timer);
  session.close();
});
```

A lost stream reconnects by itself, also when the server ends it. This goes on until you call `close()` or the server answers with status 204 or a 4xx status other than 408 and 429. `maxRetries` limits the reconnects since the last stream that opened, also the first one after that stream. Add an `error` listener, because a failed connection ends the process without one.

---

## File Upload

### Multipart Form Data

```typescript
import { post } from "nlcurl";
import { FormData } from "nlcurl";
import { readFileSync } from "node:fs";

const form = new FormData();
form.append("field", "value");
form.append("file", {
  data: readFileSync("photo.jpg"),
  filename: "photo.jpg",
  contentType: "image/jpeg",
});

const response = await post("https://httpbin.org/post", form);
```

### Native FormData and Blob

```typescript
import { post } from "nlcurl";
import { readFileSync } from "node:fs";

const photo = new Blob([readFileSync("photo.jpg")], { type: "image/jpeg" });

// The global FormData class of Node.js
const form = new FormData();
form.append("field", "value");
form.append("file", photo, "photo.jpg");

await post("https://httpbin.org/post", form);

// A Blob on its own. Content-Type: image/jpeg
await post("https://httpbin.org/post", photo);
```

---

## Proxy Usage

### HTTP Proxy

```typescript
import { get } from "nlcurl";

const response = await get("https://example.com", {
  proxy: "http://proxy.company.com:8080",
});
```

### SOCKS5 Proxy

```typescript
import { get } from "nlcurl";

const response = await get("https://example.com", {
  proxy: "socks5://127.0.0.1:1080",
});
```

### SOCKS5 with Authentication

```typescript
import { get } from "nlcurl";

const response = await get("https://example.com", {
  proxy: "socks5://proxy.example.com:1080",
  proxyAuth: ["username", "password"],
});
```

### HTTPS Proxy

```typescript
import { get } from "nlcurl";

const response = await get("https://example.com", {
  proxy: "https://secure-proxy.example.com:443",
});
```

### Environment Variable Proxies

```bash
export HTTPS_PROXY=http://proxy.company.com:8080
export NO_PROXY=localhost,127.0.0.1,.internal.corp
```

```typescript
import { get } from "nlcurl";

// Proxy is automatically resolved from environment variables,
// and again for each redirect target
const response = await get("https://example.com");
```

---

## TLS Configuration

### Client Certificates (mTLS)

```typescript
import { get } from "nlcurl";
import { readFileSync } from "node:fs";

const response = await get("https://mtls.example.com/api", {
  tls: {
    cert: readFileSync("client.crt"),
    key: readFileSync("client.key"),
    passphrase: "key-passphrase",
  },
});
```

### Custom CA Certificate

```typescript
import { get } from "nlcurl";
import { readFileSync } from "node:fs";

const response = await get("https://internal.example.com", {
  tls: {
    ca: readFileSync("internal-ca.pem"),
  },
});
```

### Certificate Pinning

```typescript
import { get } from "nlcurl";

const response = await get("https://example.com", {
  tls: {
    // Replace it with the hash of your server's own key. The key of a CA does not match
    pinnedPublicKey: "sha256//YLh1dUR9y6Kja30RrAn7JKnbQG/uEtLMkBgFF2Fuihg=",
  },
});
```

Another key fails with a `TLSError`, whose message has the pin of the server.

### Certificate Revocation List

```typescript
import { get } from "nlcurl";
import { readFileSync } from "node:fs";

const response = await get("https://internal.example.com", {
  tls: {
    ca: readFileSync("internal-ca.pem"),
    crl: readFileSync("internal-ca.crl"),   // PEM. Every CA on the path needs a list
  },
});
```

A revoked certificate fails with a `TLSError`, unless `insecure` is set. With `stealth: true`, `crl` is refused, and `ca`, `cert`, `key` and `pfx` have no effect.

### TLS Keylogging (Wireshark Decryption)

```typescript
import { setKeylogFile } from "nlcurl";

setKeylogFile("/tmp/tls-keys.log");
// New TLS connections log their keys in NSS format, except those with stealth: true
```

Or via environment variable:

```bash
export SSLKEYLOGFILE=/tmp/tls-keys.log
```

---

## Cookie Management

### Automatic Cookie Handling

```typescript
import { createSession } from "nlcurl";

const session = createSession();

// Cookies from Set-Cookie headers are automatically stored
await session.get("https://httpbin.org/cookies/set/session/abc123");

// Subsequent requests include stored cookies
const response = await session.get("https://httpbin.org/cookies");
console.log(response.json()); // { cookies: { session: "abc123" } }

session.close();
```

### Shared Cookie Jar

```typescript
import { createSession, CookieJar } from "nlcurl";

const jar = new CookieJar({ maxCookies: 5000 });

const session1 = createSession({ cookieJar: jar });
const session2 = createSession({ cookieJar: jar });

// Both sessions share the same cookie storage
await session1.get("https://httpbin.org/cookies/set/session/abc123");
const response = await session2.get("https://httpbin.org/cookies");
console.log(response.json()); // { cookies: { session: "abc123" } }

session1.close();
session2.close();
```

### Export/Import Cookies (Netscape Format)

```typescript
import { CookieJar } from "nlcurl";
import { writeFileSync, readFileSync } from "node:fs";

const jar = new CookieJar();

// Export to Netscape cookie file
writeFileSync("cookies.txt", jar.toNetscapeString());

// Import from Netscape cookie file
const jar2 = new CookieJar();
jar2.loadNetscapeString(readFileSync("cookies.txt", "utf-8"));
```

NLcURL can load a file from curl. curl skips the rows of an exported file, because they have one more column. The file does not keep `SameSite` and `Partitioned`.

### Disable Cookies

```typescript
import { createSession } from "nlcurl";

const session = createSession({ cookieJar: false });

await session.get("https://httpbin.org/cookies/set/session/abc123");
console.log(session.getCookies()); // null

session.close();
```

### SameSite-Aware Cookie Retrieval

```typescript
import { CookieJar } from "nlcurl";

const jar = new CookieJar();
// ... cookies stored via setCookies() ...

// Cross-site subresource request: only SameSite=None cookies are included
const header = jar.getCookieHeader(new URL("https://example.com/api"), {
  isSameSite: false,
  type: "subresource",
  method: "GET",
});

// Same-site top-level navigation: all matching cookies are included
const navHeader = jar.getCookieHeader(new URL("https://example.com/page"), {
  isSameSite: true,
  type: "navigate",
  method: "GET",
});
```

---

## Caching

### Enable Caching

```typescript
import { createSession } from "nlcurl";

const session = createSession({
  cacheConfig: {
    maxEntries: 500,
    maxSize: 25 * 1024 * 1024,    // 25 MiB
  },
});

// First request: fetched from server, and cached if its headers allow it
await session.get("https://example.com/data");

// Second request: served from cache if fresh
await session.get("https://example.com/data");

session.close();
```

### Cache Modes

```typescript
import { createSession } from "nlcurl";

const session = createSession({
  cacheConfig: { maxEntries: 1000 },
});

// Force bypass cache
await session.get("https://example.com/data", { cache: "no-store" });

// Always revalidate
await session.get("https://example.com/data", { cache: "no-cache" });

// Use the stored response, also when it is stale
await session.get("https://example.com/data", { cache: "force-cache" });

// Cache-only, 504 if not cached
await session.get("https://example.com/data", { cache: "only-if-cached" });

session.close();
```

### Inspect Cache Store

```typescript
import { createSession } from "nlcurl";

const session = createSession({ cacheConfig: {} });
await session.get("https://example.com/data");

const cache = session.getCache();   // null without cacheConfig
if (cache) {
  console.log(`Entries: ${cache.size}`);
  console.log(`Total size: ${cache.totalSize} bytes`);
  cache.delete("GET", "https://example.com/stale");
  cache.clear();
}

session.close();
```

---

## HSTS

### Enable HSTS

```typescript
import { createSession } from "nlcurl";

const session = createSession({
  hsts: {
    enabled: true,
    preload: [
      { host: "example.com", includeSubDomains: true },
    ],
  },
});

// This http:// URL is automatically upgraded to https://
await session.get("http://example.com/api");

session.close();
```

---

## DNS Configuration

### DNS-over-HTTPS

With stealth TLS, NLcURL asks the DoH server for the Encrypted Client Hello (ECH) configuration of a host. ECH hides the host name in the TLS handshake.

```typescript
import { createSession } from "nlcurl";

const session = createSession({
  impersonate: "chrome136",
  stealth: true,   // Without it, the DoH server is not used
  dns: {
    doh: {
      server: "https://1.1.1.1/dns-query",
      method: "POST",
      timeout: 3000,
    },
  },
});

// A host without an ECH configuration still connects, but its name is visible
await session.get("https://example.com");
session.close();
```

Set `dns` on the session, because it is not applied to a single request. The address of the host still comes from the system DNS. If the server does not accept ECH, the request fails with a `TLSError`. See [ECH Options](configuration.md#ech-options).

### Force IPv4 or IPv6

```typescript
import { get } from "nlcurl";

const ipv4 = await get("https://example.com", { dnsFamily: 4 });
const ipv6 = await get("https://example.com", { dnsFamily: 6 });
```

### SSRF Protection

```typescript
import { createSession } from "nlcurl";

const session = createSession({
  blockPrivateIPs: true,
  blockDangerousPorts: true,
});

// Blocks IP addresses in the private and reserved ranges of the list in configuration.md, in the URL
// and in redirects, and hostnames whose DNS results are only such addresses. With a proxy, the DNS
// results are not checked.
await session.get("https://example.com/api");
session.close();
```

---

## Retry and Rate Limiting

### Automatic Retry

```typescript
import { createSession } from "nlcurl";

const session = createSession({
  retry: {
    count: 5,
    delay: 2000,
    backoff: "exponential",
    jitter: 500,
  },
});

// Retries on 429, 500, 502, 503, 504, response timeouts and TLS errors
await session.get("https://unstable-api.example.com/data");
session.close();
```

### Custom Retry Predicate

```typescript
import { createSession } from "nlcurl";

const session = createSession({
  retry: {
    count: 3,
    delay: 1000,
    backoff: "linear",
    retryOn: (error, statusCode) => {
      if (statusCode === 429) return true;
      // The default rules do not retry refused connections and broken HTTP/1.1 responses
      return /ECONNREFUSED|ECONNRESET/.test(error?.message ?? "");
    },
  },
});

await session.get("https://unstable-api.example.com/data");
session.close();
```

### Rate Limiting

```typescript
import { createSession } from "nlcurl";

const session = createSession();

session.setRateLimit({
  maxRequests: 10,
  windowMs: 1000,      // 10 requests per second
});

// Requests exceeding the rate are automatically queued
const promises = Array.from({ length: 50 }, (_, i) =>
  session.get(`https://api.example.com/items/${i}`)
);

await Promise.all(promises);
session.close();
```

---

## Interceptors

### Request Interceptor

```typescript
import { createSession } from "nlcurl";

const session = createSession();

session.onRequest((req) => {
  // Add a timestamp header to every request
  return {
    ...req,
    headers: {
      ...req.headers,
      "x-request-time": new Date().toISOString(),
    },
  };
});

await session.get("https://example.com");
session.close();
```

### Response Interceptor

```typescript
import { createSession } from "nlcurl";

const session = createSession();

session.onResponse((response) => {
  console.log(`${response.request.method} ${response.url} → ${response.status} (${response.timings.total}ms)`);
  return response;
});

await session.get("https://example.com");
session.close();
```

### Async Interceptors

```typescript
import { createSession } from "nlcurl";

const session = createSession();

session.onRequest(async (req) => {
  // Fetch a dynamic token before each request
  const tokenRes = await fetch("https://auth.example.com/token");
  const { token } = (await tokenRes.json()) as { token: string };
  return {
    ...req,
    headers: { ...req.headers, authorization: `Bearer ${token}` },
  };
});

await session.get("https://api.example.com/protected");
session.close();
```

---

## Progress Tracking

### Download Progress

```typescript
import { request } from "nlcurl";

const response = await request({
  url: "https://example.com/large-file",
  stream: true,
});

let received = 0;
for await (const chunk of response.body!) {
  received += chunk.length;
  console.log(`Downloaded ${received} bytes`);
}
```

The chunks are already decompressed, if Node.js supports the encoding. `response.contentLength` is the size before that, and 0 if the server does not send it.

The `onDownloadProgress` callback is no replacement. It runs once for each response, also for a redirect, after the whole body has arrived, and only over HTTP/1.1 without `stream`.

### Upload Progress

```typescript
import { post } from "nlcurl";
import { readFileSync } from "node:fs";

const response = await post("https://example.com/upload", readFileSync("video.mp4"), {
  httpVersion: "1.1",   // The callback does not run over HTTP/2
  onUploadProgress: (event) => {
    console.log(`Uploaded: ${event.percent.toFixed(1)}%`);   // 0.0% at the start, 100.0% at the end
  },
});
```

---

## Error Handling

### Error Types

```typescript
import { get, NLcURLError, HTTPError, TimeoutError, TLSError } from "nlcurl";

try {
  await get("https://example.com/not-found", { throwOnError: true });
} catch (error) {
  if (error instanceof HTTPError) {
    // statusCode is 0 if the connection broke before the response was complete
    console.log(`HTTP ${error.statusCode}: ${error.message}`);
    console.log(`Code: ${error.code}`);  // "ERR_HTTP"
  } else if (error instanceof TimeoutError) {
    console.log(`Timeout in ${error.phase} phase`);
  } else if (error instanceof TLSError) {
    console.log(`TLS error: ${error.message}`);
  } else if (error instanceof NLcURLError) {
    console.log(`Error [${error.code}]: ${error.message}`);
  } else {
    // An error of Node.js, such as ECONNREFUSED or ENOTFOUND
    console.log(`Connection failed: ${(error as Error).message}`);
  }
}
```

### Throw on Non-2xx

```typescript
import { createSession, HTTPError } from "nlcurl";

const session = createSession({ throwOnError: true });

// Throws HTTPError for status codes outside 200-299
try {
  await session.get("https://httpbin.org/status/500");
} catch (error) {
  if (error instanceof HTTPError) console.log(error.statusCode);  // 500
}

session.close();
```

### JSON Error Serialization

```typescript
import { get, NLcURLError } from "nlcurl";

try {
  await get("https://example.com/not-found", { throwOnError: true });
} catch (error) {
  if (error instanceof NLcURLError) {
    console.log(JSON.stringify(error.toJSON(), null, 2));
    // { name, code, message, stack, statusCode }. Other errors can have cause, phase, alertCode or errorCode
  }
}
```

---

## Logging

### Debug Logging

```typescript
import { createSession, ConsoleLogger } from "nlcurl";

const session = createSession({
  logger: new ConsoleLogger("debug"),
});

// Outputs to stderr: [nlcurl:debug] request GET https://...
// Outputs to stderr: [nlcurl:debug] response GET https://... 200 45ms
await session.get("https://example.com");
session.close();
```

### JSON Structured Logging

```typescript
import { createSession, JsonLogger } from "nlcurl";

const session = createSession({
  logger: new JsonLogger("debug", "my-api-client"),   // Requests are logged at the debug level
});

// Outputs to stderr: {"timestamp":"...","level":"debug","message":"request GET https://...","service":"my-api-client"}
await session.get("https://example.com");
session.close();
```

### Set Global Default Logger

```typescript
import { setDefaultLogger, ConsoleLogger } from "nlcurl";

// All sessions created without an explicit logger will use this
setDefaultLogger(new ConsoleLogger("debug"));
```

---

## Timeouts and Abort

### Simple Timeout

```typescript
import { get } from "nlcurl";

const response = await get("https://slow-api.example.com", {
  timeout: 5000,   // 5 seconds each for TCP, TLS and the response with its body
});
```

### Per-Phase Timeouts

```typescript
import { get } from "nlcurl";

const response = await get("https://example.com", {
  timeout: {
    connect: 5000,
    tls: 5000,
    response: 10000,   // Until the body is complete, or until the headers with stream: true
  },
});
```

Use `total` instead of `response` to also limit a streamed body and the wait for a free connection. If both are set, `response` has no effect.

### AbortController

```typescript
import { get, AbortError } from "nlcurl";

const controller = new AbortController();

const timer = setTimeout(() => controller.abort(), 5000);

try {
  const response = await get("https://example.com", {
    signal: controller.signal,
  });
} catch (error) {
  if (!(error instanceof AbortError)) throw error;
  console.log("Request was aborted");
} finally {
  clearTimeout(timer);
}
```

---

## Request Body Compression

```typescript
import { post } from "nlcurl";

const largePayload = JSON.stringify({ data: "x".repeat(10000) });

const response = await post("https://example.com/api", largePayload, {
  compressBody: "gzip",
  headers: { "content-type": "application/json" },
});
// Content-Encoding: gzip is automatically set
// Body is compressed before sending (only for string and binary bodies ≥ 1024 bytes)
```

---

## Fingerprint Inspection

### Compute JA3 Hash

```typescript
import { getProfile, ja3Hash, ja3String } from "nlcurl";

const profile = getProfile("chrome136")!;
console.log(ja3String(profile.tls));
console.log(ja3Hash(profile.tls));
```

### Compute JA4 Fingerprint

```typescript
import { getProfile, ja4Fingerprint, ja4aSection } from "nlcurl";

const profile = getProfile("chrome136")!;
console.log(ja4Fingerprint(profile.tls));   // t13d1518_h2_8daaf6152771_d7f7b4672b6f
console.log(ja4aSection(profile.tls));      // t13d1518_h2
```

The value differs from that of other JA4 tools. Compare it only with values from NLcURL.

### Compute Akamai HTTP/2 Fingerprint

```typescript
import { getProfile, akamaiFingerprint } from "nlcurl";

const profile = getProfile("chrome136")!;
console.log(akamaiFingerprint(profile.h2));
// 1:65536;2:0;4:6291456;6:262144|15663105||:method,:authority,:scheme,:path
```

Other tools write the same fingerprint with `0` for no priority frames and with the short names `m,a,s,p`.

---

## CLI Usage

After a local installation, put `npx` before the command, as in `npx nlcurl https://httpbin.org/get`.

### Basic GET

```bash
nlcurl https://httpbin.org/get
```

### POST with JSON

```bash
nlcurl -X POST \
  -H "Content-Type: application/json" \
  -d '{"name": "Alice"}' \
  https://httpbin.org/post
```

### POST a Form

```bash
# Sends name=Alice&role=admin as application/x-www-form-urlencoded
nlcurl -d name=Alice -d role=admin https://httpbin.org/post
```

### Joined Short Flags

```bash
# The same as -s -S -L: silent, but show errors, and follow redirects
nlcurl -sSL https://example.com

# The same as -X PUT
nlcurl -XPUT https://httpbin.org/put
```

### Browser Impersonation

```bash
nlcurl --impersonate chrome136 --stealth https://tls.browserleaks.com/json
```

### Verbose Output

```bash
nlcurl -v https://example.com
```

Output:
```
> GET / HTTP/1.1
> Host: example.com
>
HTTP/h2 200
content-type: text/html
content-length: 1256

<!doctype html>...
```

The lines with `>` go to stderr. They always say `HTTP/1.1` and show only `Host` and the headers that come from the flags. The response headers go to stdout, before the body, unless `-o` is used.

### Save Output to File

```bash
nlcurl -o page.html https://example.com
```

### With Proxy and Cookies

```bash
nlcurl -x socks5://127.0.0.1:1080 \
  -c cookies.txt \
  https://example.com
```

### Choose the HTTP Version

```bash
# HTTP/2 if the server selects it, otherwise HTTP/1.1
nlcurl --http2 https://example.com

# Never HTTP/2
nlcurl --http1.1 https://example.com
```

### List Profiles

```bash
nlcurl --list-profiles
```
