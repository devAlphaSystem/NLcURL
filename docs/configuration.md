# Configuration Reference

Complete reference for all NLcURL configuration options, their defaults, and valid values. The options of [`WebSocketClient`](api.md#websocketclient) and [`SSEClient`](api.md#sseclient) are in the API reference.

---

## Request Options

Options that can be set on individual requests via `NLcURLRequest`. The requests of a session and the one-shot functions (`request()`, `get()`, `post()` and so on) take the same options. The table says where an option works only in one of them.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `url` | `string` | *required* | Target URL. Must use `http:` or `https:` scheme. A relative URL needs `baseURL`. A URL with a user name or password is refused with `ERR_VALIDATION`. |
| `method` | `HttpMethod` | `"GET"` | HTTP method, in upper case. Valid: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`, `QUERY`. |
| `headers` | `Record<string, string>` | `{}` | Request headers. Keys are lowercased internally. Validated against RFC 7230 token syntax. A value with a control character (except a tab) or a character above U+00FF is refused with `ERR_VALIDATION`. Both rules also apply to headers from request interceptors. |
| `body` | `RequestBody` | — | Request body. Accepts `string`, `Buffer`, `ArrayBuffer`, typed arrays, `URLSearchParams`, objects (JSON), `ReadableStream`, `Blob`, `File`, the native `FormData`, or the library's `FormData`. A stream is read into memory before the request is sent. See [`RequestBody`](api.md#requestbody) for the default content types. |
| `timeout` | `number \| TimeoutConfig` | Session default | Timeout in ms or per-phase config. See [Timeout Options](#timeout-options). |
| `signal` | `AbortSignal` | — | Abort signal for request cancellation. It also ends the wait for a free connection or HTTP/2 stream, and a streamed body that has not arrived completely, which then fails with an `AbortError`. If the abort comes while the request waits for the rate limiter, a retry delay or a request interceptor, the request fails after that wait. An abort does not stop a response from the cache or one that has arrived completely. |
| `impersonate` | `string` | Session default | Browser profile name for TLS/HTTP/2 fingerprinting. Letter case, dashes, underscores and spaces are ignored. An unknown name fails with `ERR_UNKNOWN_PROFILE`. |
| `ja3` | `string` | — | Not applied. The TLS fingerprint comes from `impersonate`. |
| `akamai` | `string` | — | Not applied. The HTTP/2 fingerprint comes from `impersonate`. |
| `stealth` | `boolean` | `false` | Use the custom stealth TLS engine instead of Node.js TLS. Without `impersonate`, its ClientHello follows the latest Chrome profile. |
| `followRedirects` | `boolean` | `true` | Automatically follow HTTP redirects (301, 302, 303, 307, 308). With `false`, the redirect response is returned. |
| `maxRedirects` | `number` | `20` | Maximum number of redirects to follow. Above it, the request fails with `ERR_MAX_REDIRECTS`. A redirect back to an earlier URL is followed and counts toward the limit. |
| `insecure` | `boolean` | `false` | Skip TLS certificate verification. See [TLS Options](#tls-options) for the checks that stay active. |
| `proxy` | `string` | From the environment | Proxy URL. Supports `http://`, `https://`, `socks4://`, `socks5://`. See [Proxy Options](#proxy-options). |
| `proxyAuth` | `[string, string]` | — | Proxy credentials as `[username, password]`. |
| `httpVersion` | `"1.1" \| "2"` | Auto (ALPN) | HTTP version to use, also with a browser profile. `http://` URLs always use HTTP/1.1. `"2"` uses HTTP/2 if the server selects it, otherwise HTTP/1.1. `"1.1"` never uses HTTP/2, and an `https://` request fails when the server only offers HTTP/2. `"1.1"` changes the ALPN extension of the fingerprint and removes ALPS if the profile has it. `"2"` does not change the fingerprint. HTTP/3 is not supported. |
| `baseURL` | `string` | Session default | Base URL for relative URL resolution. It works like a link on a page: with `https://a.example/v1/`, `users` gives `/v1/users`, but `/users` gives `/users`. |
| `params` | `Record<string, string \| number \| boolean>` | — | Query parameters appended to the URL. Parameters that the URL already has are kept. A `URLSearchParams` object is refused. `null`/`undefined` values are skipped. |
| `cookieJar` | `boolean \| string \| CookieJar` | `true` | Cookie storage of a one-shot function. `true` creates a new jar, `false` disables cookies, or pass an existing `CookieJar`. A string acts like `true`, no file is read. No effect on a request of a session, which always uses the jar of the session. |
| `acceptEncoding` | `string` | — | No effect. Set an `accept-encoding` header instead. Without it, only a browser profile sends an `Accept-Encoding` header, without `zstd` if Node.js doesn't support it. Compressed responses are decompressed in both cases. |
| `headerOrder` | `string[]` | — | Not applied. The headers of the browser profile come first, in its order, and then the other headers in the order in which they were set. |
| `dnsFamily` | `4 \| 6` | Both | Use only the IPv4 or only the IPv6 addresses of a host name. The other family is not a fallback. With a proxy, this applies to the address of the proxy. |
| `stream` | `boolean` | `false` | Return a streaming response. When `true`, `response.body` is a `Readable` stream, or `null` for the 504 of `only-if-cached`. A slow reader does not slow the server down, so data that is not read yet stays in memory. See "Failed streams" below. |
| `logger` | `Logger` | Default logger | Logger instance of a one-shot function. No effect on a request of a session, which always uses the logger of the session. |
| `tls` | `TLSOptions` | Session default | Client certificate, CA, pinning and revocation options. See [TLS Options](#tls-options). |
| `dns` | `DNSConfig` | — | Not applied. Set `dns` on the session. The one-shot functions cannot use DNS-over-HTTPS. |
| `ech` | `ECHOptions` | Session default | Encrypted Client Hello configuration. Needs `stealth`. See [ECH Options](#ech-options). |
| `auth` | `AuthConfig` | Session default | HTTP authentication. See [Auth Options](#auth-options). |
| `cache` | `CacheMode` | `cacheConfig.mode` | Cache mode for this request. A session without `cacheConfig` ignores it. See [Cache Options](#cache-options). |
| `range` | `string` | — | Range header value (e.g., `"bytes=0-499"`). A `range` header in `headers` takes precedence. |
| `onUploadProgress` | `ProgressCallback` | — | Called before the request is sent (0 percent) and after it is written (100 percent). The byte counts include the request headers. Only for HTTP/1.1 without `stream`. |
| `onDownloadProgress` | `ProgressCallback` | — | Called once after response body download, with the size before decompression. Only for HTTP/1.1 without `stream`. |
| `onEarlyHints` | `EarlyHintsCallback` | — | Called when 103 Early Hints with a `Link` header are received. Only for HTTP/1.1 without `stream`. |
| `throwOnError` | `boolean` | `false` | Throw `HTTPError` on non-2xx status codes. This includes cached responses and the 504 of `only-if-cached`. |
| `expect100Continue` | `boolean` | `false` | Send an `Expect: 100-continue` header with a request that has a body. The body follows at once, without waiting for the `100 Continue` response. |
| `compressBody` | `RequestEncoding` | Session default | Compress the request body. Valid: `"gzip"`, `"deflate"`, `"br"`. Only applied to string and binary bodies (`Buffer`, `ArrayBuffer`, typed arrays) ≥ 1024 bytes. Other body types are sent uncompressed. Skipped when the request already has a `Content-Encoding` header. A compressed string gets no default `Content-Type`, so set that header yourself. |
| `methodOverride` | `"QUERY"` | — | Send as POST with `X-HTTP-Method-Override: QUERY` header. |
| `blockPrivateIPs` | `boolean` | `false` | Block private/reserved literal IPs, also in redirects, and DNS-resolved addresses of connections without a proxy (SSRF protection). See [Security Options](#security-options). |
| `blockDangerousPorts` | `boolean` | `false` | Block requests to the ports of a built-in list that is based on the WHATWG blocklist. Also enforced on redirect targets. See [Security Options](#security-options). |
| `referrerPolicy` | `ReferrerPolicy` | `"strict-origin-when-cross-origin"` | Policy for the `Referer` header of a request that follows a redirect. It replaces or removes a `Referer` header of the caller there. A `Referrer-Policy` header in the redirect response takes precedence for that redirect. The first request has a `Referer` only if you set one, and the policy does not change it. See [`ReferrerPolicy`](api.md#referrerpolicy) for the values. |
| `maxResponseSize` | `number` | Session default | Maximum size of the decompressed body in bytes. `Infinity` removes the limit of the session for one request. A larger body fails with `ERR_BODY_TOO_LARGE`, but only after the complete download, so the option does not limit traffic or memory. Not checked with `stream`. Whatever its value is, an HTTP/1.1 body above 128 MiB before decompression fails, except with `stream`. |
| `integrity` | `string` | — | Hash that the decompressed body must have, as `sha256-`, `sha384-` or `sha512-` and a base64 or base64url value. With several hashes, separated by spaces, only those with the strongest algorithm count, and one of them must match. Otherwise the request fails with `ERR_INTEGRITY_MISMATCH`. Not checked with `stream`, for an empty body, and for responses that come from the cache without a request. |

**Failed streams:** If the connection fails or ends before the body is complete, or if compressed data is corrupt, the stream fails with an error. When the server ends an HTTP/1.1 connection too early, the bytes that arrived come first, and the error follows them. When the connection breaks, bytes that are not read yet are lost. An `error` listener that is added after the failure still gets the error, and a stream without a listener does not end the process.

**Empty streams:** A response without a body (HEAD, 204, 304 or a length of zero) gives an empty stream, also with a `Content-Encoding` header.

---

## Session Options

Options set on `NLcURLSessionConfig` that apply as defaults to all requests in a session.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `baseURL` | `string` | — | Base URL for resolving relative URLs. |
| `headers` | `Record<string, string>` | `{}` | Default headers merged into every request. |
| `timeout` | `number \| TimeoutConfig` | — | Default timeout for all requests. See [Timeout Options](#timeout-options). |
| `impersonate` | `string` | — | Default browser profile. |
| `ja3` | `string` | — | Not applied. |
| `akamai` | `string` | — | Not applied. |
| `stealth` | `boolean` | `false` | Use stealth TLS engine for all requests. |
| `proxy` | `string` | From the environment | Default proxy URL. |
| `proxyAuth` | `[string, string]` | — | Default proxy credentials. |
| `followRedirects` | `boolean` | `true` | Follow redirects by default. |
| `maxRedirects` | `number` | `20` | Max redirects for all requests. |
| `insecure` | `boolean` | `false` | Skip TLS verification for all requests. |
| `httpVersion` | `"1.1" \| "2"` | Auto | HTTP version to use, also with a browser profile. `http://` URLs always use HTTP/1.1. `"2"` uses HTTP/2 if the server selects it, otherwise HTTP/1.1. `"1.1"` never uses HTTP/2, and an `https://` request fails when the server only offers HTTP/2. `"1.1"` changes the ALPN extension of the fingerprint and removes ALPS if the profile has it. `"2"` does not change the fingerprint. HTTP/3 is not supported. |
| `cookieJar` | `boolean \| string \| CookieJar` | `true` | Session-wide cookie storage. See [Cookie Options](#cookie-options). |
| `retry` | `Partial<RetryConfig>` | — | Automatic retry configuration. Retries are off unless `count` is above 0. See [Retry Options](#retry-options). |
| `acceptEncoding` | `string` | — | No effect. Set an `accept-encoding` header in `headers` instead. |
| `dnsFamily` | `4 \| 6` | Both | Default DNS family. |
| `logger` | `Logger` | Default logger | Session logger. The default logger is `ConsoleLogger("warn")` or the one from `setDefaultLogger()`. |
| `tls` | `TLSOptions` | — | Default TLS options. |
| `throwOnError` | `boolean` | `false` | Throw on non-2xx responses. |
| `onUploadProgress` | `ProgressCallback` | — | No effect. Set it on each request. |
| `onDownloadProgress` | `ProgressCallback` | — | No effect. Set it on each request. |
| `cacheConfig` | `CacheConfig` | — | Cache store configuration. Without it, the session has no cache. |
| `hsts` | `HSTSConfig` | — | HSTS store configuration. Without it, HSTS is off. |
| `dns` | `DNSConfig` | — | DNS configuration. Only the ECH lookup of stealth TLS uses it. See [DNS Options](#dns-options). |
| `ech` | `ECHOptions` | — | ECH configuration. |
| `altSvc` | `boolean` | `true` | Store the alternatives from `Alt-Svc` response headers, for `session.getAltSvc()`. Requests do not use them. |
| `auth` | `AuthConfig` | — | Default authentication. See [Auth Options](#auth-options). |
| `compressBody` | `RequestEncoding` | — | Default request body compression. Skipped when the request already has a `Content-Encoding` header. |
| `blockPrivateIPs` | `boolean` | `false` | Block private/reserved literal IPs, also in redirects, and DNS-resolved addresses of connections without a proxy. |
| `blockDangerousPorts` | `boolean` | `false` | Block all requests (including redirects) to the ports of the built-in list. |
| `referrerPolicy` | `ReferrerPolicy` | `"strict-origin-when-cross-origin"` | Default policy for the `Referer` header after a redirect. |
| `maxResponseSize` | `number` | — | Default maximum body size in bytes. |
| `xsrfCookieName` | `string` | — | Name of the jar cookie whose value is sent as a header over HTTPS. Without it, no such header is sent. See [XSRF/CSRF Protection](api.md#xsrfcsrf-protection). |
| `xsrfHeaderName` | `string` | `"X-XSRF-TOKEN"` | Name of that header. |

**Merge precedence:** A request option overrides the session option with the same name, except `cookieJar`, `logger` and `dns`, which only the session sets. An object, such as `timeout`, `tls`, `ech` or `auth`, replaces the whole object of the session. A request option that is `undefined` keeps the session value. Headers are merged by name in any letter case, with request headers taking precedence over session headers.

**Validation:** These values are checked before anything is sent, and a wrong one fails with an `NLcURLError` (`ERR_VALIDATION`): `url`, `method`, `headers`, `params`, `body`, `timeout`, `httpVersion`, `dnsFamily`, `maxRedirects` and `maxResponseSize` (integers from 0, `maxResponseSize` also `Infinity`), `impersonate`, `proxy` and the `baseURL` of the session (not empty), the fields of `retry` except `retryOn`, and the upper limit of `dns.doh.timeout` (2147483647). `createSession()` throws the error for the options of the session, except for a wrong header name or value, which fails each request. For an `https://` URL, `tls.crl` with stealth TLS and `ech` options that the TLS engine cannot apply fail in the same way. A `dns.doh.server` that is no URL throws a `TypeError` of Node.js. Other options are not checked.

---

## Security Options

`blockPrivateIPs` is enforced before outbound network activity and again after DNS resolution. URL validation blocks literal private/reserved IP hosts with `ERR_VALIDATION`, redirects are revalidated before following, and for a connection without a proxy, the connection layer filters every A/AAAA address returned by system DNS. If all resolved addresses are private/reserved, the request fails with `ERR_BLOCKED_ADDRESS`.

The private/reserved check covers these addresses:
- IPv4: `0.0.0.0/8`, loopback, RFC 1918 private networks, link-local, carrier-grade NAT, `192.0.0.0/24`, documentation, benchmarking, multicast and reserved ranges.
- IPv6: loopback, unspecified, link-local, site-local, unique-local, NAT64 and 6to4 addresses, and IPv4-mapped and IPv4-compatible addresses with a private IPv4 address. Other ranges, such as multicast, are not covered.

`blockDangerousPorts` blocks explicit URL ports with `ERR_VALIDATION` during initial request validation and redirect validation. The built-in list is based on the WHATWG dangerous port list, but it does not contain every port of that list.

With either option, a URL above 65,535 characters is refused with `ERR_VALIDATION`.

Session-level `blockPrivateIPs` and `blockDangerousPorts` act as defaults for every request in that session. Request-level values override the session default.

Both checks use the URL after the request interceptors and after an HSTS upgrade. An open connection from a request without `blockPrivateIPs` is not used for a request with it.

**Proxies:** With a proxy, also one from the environment variables, `blockPrivateIPs` blocks only literal addresses in the URL. The proxy resolves host names, so NLcURL cannot see which address it connects to. Block private addresses at the proxy as well.

---

## Auth Options

| `type` | Required fields | Behavior |
|--------|-----------------|----------|
| `"basic"` | `username` | Sends `Authorization: Basic`. `password` is empty by default. |
| `"bearer"` | `token` | Sends `Authorization: Bearer`. |
| `"digest"` | `username` | Sends the first request without a login, and answers a `401` once if a Digest challenge comes first in it. The server must put the name of an algorithm other than MD5 in quotes. `password` is empty by default. |
| `"aws-sigv4"` | `awsRegion`, `awsService`, `awsAccessKeyId`, `awsSecretKey` | Sends an AWS Signature Version 4 in the `Authorization` header. The signature covers `x-amz-date`, and with `awsSessionToken` also `x-amz-security-token`, but these headers are not sent, and the body is not signed. AWS needs them to check a signature, so use an AWS library to sign requests. |
| `"negotiate"`, `"ntlm"` | `token` | Sends `Negotiate <token>` or `NTLM <token>`. See [Negotiate/NTLM authentication](api.md#authconfig). |

If a required field is missing, the request is sent without the header and without an error. An `authorization` header in `headers` takes precedence over `auth`, unless it is empty. With `digest`, it is replaced after a `401` that the session can answer. A redirect to another origin removes the credentials. `auth` is for the server. For a proxy, use `proxyAuth`.

---

## TLS Options

```typescript
interface TLSOptions {
  cert?: string | Buffer;        // Client certificate (PEM)
  key?: string | Buffer;         // Client private key (PEM)
  passphrase?: string;           // Passphrase of the key or the PKCS#12 bundle
  pfx?: string | Buffer;         // PKCS#12 bundle
  ca?: string | Buffer | Array<string | Buffer>;  // Trusted CA certificates (PEM), instead of the Node.js list
  pinnedPublicKey?: string | string[];  // sha256//<base64> SPKI pins
  crl?: string | Buffer | Array<string | Buffer>;  // Certificate revocation lists (PEM)
}
```

A request that sets `tls` replaces the whole `tls` object of the session. Repeat `ca` and the other fields that it needs.

**Engines:** The standard engine uses all fields. The stealth engine uses only `pinnedPublicKey`. It refuses `crl` and ignores `ca`, `cert`, `key`, `passphrase` and `pfx`, so it refuses a server with a private CA unless `insecure` is set, and it cannot connect to a server that requires a client certificate.

**Revocation lists:** With `crl`, the standard engine refuses a certificate that a list names, unless `insecure` is set. Every CA on the path must have a list, otherwise the connection fails.

**Session tickets:** Each session keeps up to 256 TLS 1.3 session tickets. The standard engine uses a ticket for up to two hours to reconnect faster. TLS 1.2 connections are not resumed. The engine uses a ticket only for the same server with the same TLS options (also the client certificate), proxy and profile. On a resumed connection it checks the pins again and, unless `insecure` is set, the host name. The stealth engine does not resume sessions.

**Server name (SNI):** An IP address is not sent as the server name, and a dot at the end of a host name is removed (RFC 6066). The certificate must still contain the address or the name.

**Certificate pinning:** Pins are in the format `sha256//<base64-SHA256-of-SPKI-DER>`. A `TLSError` is thrown if the server certificate's SPKI hash does not match any pin. An empty array disables pinning. Pins also apply with `insecure: true`. In stealth mode, a server that sends no certificate is refused, so it cannot avoid the pin.

**Certificate checks in stealth mode:** The server must send a certificate and prove that it has the private key. The proof is CertificateVerify in TLS 1.3 and the signed ServerKeyExchange in TLS 1.2. The engine checks the hostname, the validity dates and the signature of every certificate on the path to a root in the Node.js bundled list. The server must send its certificates in the order of that path. The hostname must be in `subjectAltName`. The common name is not used, so a certificate that names the host only there is refused unless `insecure` is set. Path length limits and name constraints of every CA on the path apply, also those of the root. A request with a certificate revocation list fails with `ERR_VALIDATION` before it connects, because the engine cannot check one. Chrome and Edge profiles offer Brotli certificate compression in TLS 1.3 (RFC 8879). A compressed certificate gets the same checks, and it is refused if the profile did not offer compression.

With `insecure: true`, the stealth engine skips only the hostname, the validity dates and the path to a trusted root. The certificate, the proof of the private key and any pins are still required.

**Stealth TLS engine:** When `stealth: true` is set, the request uses NLcURL's custom TLS 1.2/1.3 implementation instead of Node.js's built-in TLS. This engine builds the ClientHello from the browser profile (cipher suite order, extension order, GREASE values, supported groups, signature algorithms). It does not send every key share that the newest profiles list, so the result can differ from the real browser. If the server negotiates TLS 1.2 instead of 1.3, the engine completes the TLS 1.2 handshake with Extended Master Secret support (RFC 7627). Plain HTTP (`http://`) requests work correctly with `stealth: true`; the stealth engine is only activated for HTTPS connections.

**Browser profile without stealth:** The standard engine takes the TLS 1.2 cipher suites, groups, signature algorithms and ALPN protocols from the profile. Node.js decides the rest of the ClientHello, such as the order of the extensions. The HTTP headers and the HTTP/2 settings follow the profile with both engines.

**Minimum TLS version:** TLS 1.2 (enforced by both the Node.js engine and stealth engine).

---

## Timeout Options

A numeric timeout value applies to each phase on its own, so a request can take longer than the number. Use `TimeoutConfig` for per-phase control.

```typescript
import { get } from "nlcurl";

// The same limit for each phase
await get("https://example.com", { timeout: 30000 });

// Per-phase timeouts
await get("https://example.com", {
  timeout: {
    connect: 10000,    // TCP connection
    tls: 10000,        // TLS handshake
    response: 15000,   // From sending the request to the response
  },
});
```

| Phase | What it limits | Without it | Error |
|-------|----------------|------------|-------|
| `connect` | The TCP connection. With an HTTP or HTTPS proxy, the whole way to the open tunnel. | 30000ms | `Error` with the code `ETIMEDOUT`, or `ProxyError` with a proxy |
| `tls` | The TLS handshake. | `connect`. Then, with stealth, `total`. Otherwise 30000ms. | `TLSError` |
| `response` | The time from sending the request to the end of the response. With `stream: true`, it ends when the headers arrive. | No limit | `TimeoutError` with the phase `"response"` |
| `total` | The wait for a free connection, and the time from sending the request to the end of the response, also with `stream: true`. If `total` is set, `response` has no effect. | No limit | `TimeoutError` with the phase `"total"` for the wait, otherwise `"response"` |

All values are in milliseconds. Must be positive finite numbers up to 2147483647, because Node.js timers cannot hold more. Other values are refused with `ERR_VALIDATION`. Without `response` and `total`, a response has no limit. With `stream: true`, a numeric timeout also limits the body.

**No limit for the whole request:** `total` does not include the time to connect and the TLS handshake. Each redirect, each retry and the second request of a Digest login starts all limits again. The DNS lookup has no limit. To limit the whole request, use `signal: AbortSignal.timeout(ms)`. See `signal` in [Request Options](#request-options) for the waits that it does not interrupt.

A request can wait for a free connection or HTTP/2 stream (see [Connection Pool](#connection-pool)). This wait counts toward a numeric timeout and toward `total`. `connect`, `tls` and `response` start after it. Without a numeric timeout or `total`, the request waits until a connection is free.

**Defaults:**
- CLI: 30000ms for each phase
- TLS handshake: 30000ms, for both engines
- DoH resolver: 5000ms
- Happy Eyeballs: 30000ms for all addresses of the host together, 250ms stagger delay
- SOCKS proxy: 30000ms. `connect` changes only the limit for the TCP connection to the proxy. Each reply of the proxy has a fixed limit of 30000ms.
- HTTP proxy: 30000ms

---

## Retry Options

Set `retry` on the session. Retries are off until `count` is above 0. The other fields have defaults.

```typescript
interface RetryConfig {
  count: number;              // Max retry attempts after the first request, an integer from 0. Without it, retries are off
  delay: number;              // Base delay in ms, above 0 and up to 2147483647 (default: 1000)
  backoff: "linear" | "exponential";  // Backoff strategy (default: "exponential")
  jitter: number;             // Max random jitter in ms, up to 2147483647 (default: 200)
  retryOn?: (error: Error | null, statusCode?: number) => boolean;  // Replaces the default conditions
}
```

`retryOn` gets the error and no status code, or `null` and the status code. After the last attempt, the last response is returned or the last error is thrown.

**Methods:** A retry repeats every method, also `POST` and `PATCH`. For requests that must not be sent twice, use a session without `retry`, because `retryOn` does not get the method. Even then, a redirect that keeps the method, such as 307, and a Digest login send the body again. If an HTTP/2 server ends a request with error code 0 before the response is returned to you, the session sends it once more, but a `POST` or `PATCH` only if the server did not process it. A retry starts again at the first URL, also after redirects.

**Backoff calculation:**
- `exponential`: delay × 2^(attempt-1), capped at 32× base delay.
- `linear`: delay × attempt number.
- Final delay = computed delay + random(0, jitter), at most 2147483647 ms.

**Retry-After header:** When the server sends a `Retry-After` header (integer seconds or HTTP-date), NLcURL waits for the header value, capped at 5 minutes (300,000ms), and then for the normal delay.

**Default retryable conditions:**
- Error types: `ConnectionError`, `TimeoutError`, `TLSError`
- HTTP/2 error codes: PROTOCOL_ERROR (1), INTERNAL_ERROR (2), REFUSED_STREAM (7), CANCEL (8), ENHANCE_YOUR_CALM (11), HTTP_1_1_REQUIRED (13)
- HTTP status codes: 429, 500, 502, 503, 504

**Connection failures:** A refused connection, an unknown host name and a TCP connection timeout give a Node.js `Error` with a code such as `ECONNREFUSED`, a connection that breaks gives an `HTTPError` with the `statusCode` 0, and a failed proxy gives a `ProxyError`. The default conditions do not include them. This `retryOn` also retries after them:

```typescript
import { createSession } from "nlcurl";

const session = createSession({
  retry: {
    count: 3,
    retryOn: (error, statusCode) => error !== null || [429, 500, 502, 503, 504].includes(statusCode ?? 0),
  },
});
```

**Never retried:** `AbortError` and errors with the code `ERR_VALIDATION`, such as an unsupported option, are never tried again. `retryOn` is not called for them. An abort during a retry delay takes effect after the delay. The second request of a Digest login is not retried either.

---

## Cache Options

```typescript
interface CacheConfig {
  enabled?: boolean;          // Default: true (when cacheConfig is provided)
  maxEntries?: number;        // Default: 1000
  maxSize?: number;           // Default: 52428800 (50 MiB)
  mode?: CacheMode;           // Default: "default"
}
```

The cache works only in a session with `cacheConfig`. Without it, or with `enabled: false`, the `cache` option of a request has no effect, so `only-if-cached` also uses the network. A one-shot function with `cache` starts with an empty cache, so it never finds a stored response.

**What is stored:** Responses to `GET` and `HEAD` with the status 200, 203, 204, 300, 301, 308, 404, 405, 410, 414 or 501, and other statuses if the response has `max-age` or `s-maxage`. Responses with `no-store`, `Vary: *` or the status 206 or 304 are not stored. `private` responses are stored.

**Cache modes:**

| Mode | Behavior |
|------|----------|
| `"default"` | Serve fresh responses from cache. Conditionally revalidate stale responses using `If-None-Match` / `If-Modified-Since`. `stale-while-revalidate` has no effect. |
| `"no-store"` | Bypass cache entirely. Never read from or write to cache. An unsafe method still removes the entries of its URL after a 2xx or 3xx response. |
| `"no-cache"` | Always revalidate with the origin server, even if cached response is fresh. |
| `"force-cache"` | Serve cached responses regardless of freshness. Without one, use the network. |
| `"only-if-cached"` | Return the cached response, fresh or stale, or a synthetic 504 Gateway Timeout. |

`cacheConfig.mode` applies to every request that has no `cache` option.

**Security options:** A stored response is used only for requests with the same TLS, proxy, DNS and profile options as the request that stored it. A response to a request with `insecure: true`, other pins or another client certificate never reaches a request with other options. The effective HTTP credentials count too, such as two Bearer tokens: `proxy-authorization`, and an `authorization` header or, without one, `auth`. For the changing headers of Digest and SigV4, `auth` counts. The `host` header counts as well. Cookies and other headers, such as `x-api-key`, count only if the response names them in `Vary`, so use a separate session for each user. Each combination of these effective values has its own entry.

**Freshness calculation (RFC 9111):**
1. `s-maxage` directive (highest priority for shared caches)
2. `max-age` directive
3. `Expires` header minus `Date` header
4. Heuristic: 10% of the time from `Last-Modified` until the response was stored, capped at 86400 seconds (24 hours)

A response without any of them is stale at once.

**Request-side Cache-Control directives:** The cache also honors request-side `Cache-Control`: `max-age`, `min-fresh`, `max-stale`, `no-store`, and `no-cache`.

**Age header:** A response that comes from the cache without a request has an `Age` header with the initial age plus the time in the cache. A 304 starts the time in the cache again, but keeps the initial age.

**Unsafe method invalidation:** POST, PUT, DELETE, and PATCH requests invalidate matching cached entries when the response status is 2xx or 3xx.

**Streams:** A streamed response is not stored. A streamed request that is served from the cache gets a readable `body`. The synthetic 504 has no `body` and skips the response interceptors.

**Redirects:** The final response is stored under its own URL. Following a redirect leaves the original URL uncached, so `only-if-cached` returns 504 unless that URL already has a matching entry. With `followRedirects: false`, a redirect response can be stored under its own URL. In the default mode, later requests get the fresh stored redirect and do not follow it.

**Eviction:** LRU by access time. Size-based eviction makes room for a new response when the total would exceed `maxSize`. A single body above `maxSize` is still stored, after all other entries are removed. Multi-variant Vary entries are evicted across all variants.

---

## HSTS Options

```typescript
interface HSTSConfig {
  enabled?: boolean;              // Default: true (when hsts is provided)
  preload?: HSTSPreloadEntry[];
}

interface HSTSPreloadEntry {
  host: string;
  includeSubDomains?: boolean;    // Default: false
}
```

HSTS is disabled by default. Any `hsts` object, also an empty one, enables it unless `enabled` is `false`. When enabled, the session:
- Parses `Strict-Transport-Security` headers from HTTPS responses, also from redirects.
- Automatically upgrades `http://` URLs to `https://` for known HSTS hosts, also for URLs from interceptors and redirects.
- Supports `includeSubDomains` with domain hierarchy traversal.
- Ignores HSTS headers from non-HTTPS responses and IP addresses.
- Removes HSTS entries when `max-age=0` is received.
- Preloaded entries receive a 20-year expiration.
- Keeps the policies in memory. See [`HSTSStore`](api.md#hstsstore) to save and load them.

---

## DNS Options

```typescript
interface DNSConfig {
  doh?: DoHConfig;
  httpsRR?: boolean;      // Not applied. With `doh`, the lookup is made with any value
}

interface DoHConfig {
  server: string;          // https:// URL of the DoH server (e.g., "https://1.1.1.1/dns-query")
  method?: "GET" | "POST"; // Default: "POST"
  timeout?: number;        // Default: 5000ms
  bootstrap?: boolean;     // Default: true (keep the address of the DoH server for 5 minutes)
  cache?: DNSCacheConfig;
}

interface DNSCacheConfig {
  maxEntries?: number;     // Default: 500
  minTTL?: number;         // Default: 30 seconds
  maxTTL?: number;         // Default: 86400 seconds (24 hours)
  pinning?: boolean;       // Default: true. Only for A and AAAA lookups with DoHResolver
}
```

**DNS-over-HTTPS does not hide host names:** A session looks up the addresses of every host with the system DNS, also with `doh`. It uses `doh` only for the ECH configuration of stealth TLS. For your own lookups over HTTPS, use [`DoHResolver`](api.md#dohresolver).

`doh` works only on a session. Use an `https://` URL, because queries to an `http://` URL are not encrypted. `POST` does not send the query part of the URL, so use `GET` if the server needs it. The system DNS resolves the name of the DoH server, with any value of `bootstrap`. Its certificate is always checked against the Node.js list, without `insecure` and `tls.ca`.

**DNS resolution order:**
1. With stealth TLS, if `doh` is configured, look up the HTTPS records of the host for its ECH configuration. This does not happen with a proxy, with `ech.enabled: false` or with an `echConfigList`. Without `doh` there is no lookup result, because the system resolver of Node.js cannot query these records.
2. Look up the addresses of the host with the system DNS. With a proxy, this is the host of the proxy, and the proxy looks up the target.
3. Without a proxy, Happy Eyeballs v2 dual-stack connection racing with 250ms stagger.

**EDNS(0):** DNS queries include EDNS(0) OPT records (RFC 6891) with padding (RFC 7830) by default when using the DoH resolver, improving DNS privacy by obscuring query size.

---

## ECH Options

```typescript
interface ECHOptions {
  enabled?: boolean;       // true needs stealth TLS. With false, ECH is not used and the other options are ignored
  echConfigList?: Buffer | string;  // ECHConfigList (or base64-encoded). Needs stealth TLS
  grease?: boolean;        // Not supported. true is refused
  maxRetries?: number;     // Not applied
}
```

ECH works only with `stealth: true`. The standard TLS engine of Node.js cannot send it. So that the hostname is not sent in the clear by mistake, these options fail an `https://` request with an `NLcURLError` (`ERR_VALIDATION`) before it connects:

- `echConfigList` or `enabled: true` without stealth: `Explicit ECH requires stealth TLS`.
- `grease: true` with either engine: `Explicit ECH GREASE is not supported`.

With stealth TLS, unless `enabled` is `false`, NLcURL:
1. Uses the provided `echConfigList` if specified.
2. Otherwise checks for an ECHConfigList in the HTTPS DNS records of the host. This needs `dns.doh`, because the system resolver of Node.js cannot query these records. Requests without stealth or with a proxy do not look them up.

Supported HPKE cipher: DHKEM(X25519, HKDF-SHA256) with AES-128-GCM or ChaCha20-Poly1305.

In stealth mode, the engine uses the first entry of the list that it supports (RFC 9849). ECH is used with every profile, also with profiles that have no ECH extension of their own.

- If no entry is supported, the connection continues without ECH, and the hostname is visible on the network.
- A malformed list fails with a `TLSError` (alert 50).
- If the server does not accept ECH, the connection fails with a `TLSError` (usually alert 121) before the request is sent, also with `insecure: true`. This can happen when the configuration is out of date. The engine does not retry with `retry_configs` of the server.

Without a configuration, a profile that has an ECH extension sends random data in it, as the browser does. This does not depend on the `grease` option. The `maxRetries` option is not applied.

---

## Proxy Options

**Supported proxy schemes:**

| Scheme | Description |
|--------|-------------|
| `http://` | HTTP CONNECT tunneling (proxy port default: 8080) |
| `https://` | HTTPS CONNECT tunneling (proxy port default: 443) |
| `socks4://` | SOCKS4a proxy (proxy port default: 1080). The proxy must support SOCKS4a, because the target is always sent as a name. |
| `socks5://` | SOCKS5 proxy with optional auth (proxy port default: 1080) |

Requests for `http://` URLs also go through a CONNECT tunnel. Any other scheme, such as `socks5h://`, is treated as an HTTP proxy. The certificate of an `https://` proxy is always checked against the Node.js list, without `insecure` and `tls.ca`.

**Proxy authentication:** Set `proxyAuth`, also for a proxy from the environment. A user name and password in the proxy URL are ignored.
- HTTP and HTTPS proxies: `Proxy-Authorization: Basic` header.
- SOCKS5: Username/password sub-negotiation (RFC 1929). Both values must have 1 to 255 bytes.
- SOCKS4: No authentication.

Other schemes, such as Digest, do not work for the tunnel. A `proxy-authorization` header in `headers` goes to the target server and not to the proxy.

**Proxy resolution priority:**
1. Request-level `proxy` option.
2. Session-level `proxy` option.
3. Environment variables (see [Environment Variables](#environment-variables)).

A proxy from the environment is chosen again for each redirect target. A proxy set as an option applies to every redirect. No option turns off the proxies from the environment. Use `NO_PROXY` for that.

---

## Cookie Options

**Session-level:**
- `cookieJar: true` (default) — Create a new cookie jar for the session. A string does the same. To read a cookie file, see [`CookieJar`](api.md#cookiejar).
- `cookieJar: false` — Disable cookie handling.
- `cookieJar: existingJar` — Share a `CookieJar` instance across sessions.

A request cannot change the jar of its session.

**Cookies from the caller:** Cookies in the `cookie` header (CLI: `-b`) are sent together with the matching jar cookies, and they are not stored in the jar. If both have a cookie with the same name, only the one from the header is sent.

**Interceptors:** The jar cookies are chosen after the request interceptors, for the URL that they return. An interceptor sees only the caller's cookies. If it changes the origin of the URL, the caller's cookies and other credentials are removed. See [`session.onRequest`](api.md#sessiononrequestfn).

**Redirects:** The jar cookies are chosen again for each redirect target. The caller's cookies are sent again while the redirects stay on the same origin (scheme, host and port). A redirect to another origin removes the caller's cookies and the `authorization`, `proxy-authorization`, `x-xsrf-token` and `xsrfHeaderName` headers for the rest of the redirects, also if one leads back to the first origin. A redirect from HTTPS to HTTP sends no cookies. Other headers, such as `x-api-key`, are sent to every target.

**Scope:** A cookie that was set without `Domain` is sent only to the exact host that set it. A cookie with `Domain` is also sent to the subdomains of that domain.

**CookieJar configuration:**

```typescript
import { CookieJar } from "nlcurl";

const jar = new CookieJar({
  maxCookies: 3000,             // Default: 3000
  maxCookiesPerDomain: 180,     // Default: 180
})
```

**Cookie security enforcement:**
- `__Host-` prefixed cookies must be `Secure`, have no `Domain`, and have the effective path `/`.
- `__Secure-` prefixed cookies must be `Secure`.
- `SameSite` defaults to `"lax"` when not specified, and `SameSite=None` requires `Secure`. A session treats every request as same-site, so `SameSite` does not hold back cookies there, also not on a redirect from another site.
- `Partitioned` cookies require `Secure`.
- Cookies on IP addresses can set the `Domain` attribute only to that address.
- Public suffix domains are rejected via the Mozilla Public Suffix List. The Punycode form (`xn--`) of a suffix with several labels can be missed. Cookies from a file are not checked.
- A response can set at most 50 cookies, each with up to 4096 characters in its name and value. A request sends at most 150 cookies from the jar. If they have more than 8190 bytes, cookies are left out, but not the first one. Cookies from a file are not checked for their size. `Max-Age` is capped at 400 days.

---

## Rate Limiting

```typescript
import { createSession } from "nlcurl";

const session = createSession();
session.setRateLimit({
  maxRequests: 10,    // Bucket capacity, an integer above 0
  windowMs: 1000,     // Refill window in milliseconds, above 0
});
```

Token-bucket algorithm: tokens are fully refilled to `maxRequests` at the start of each window. When tokens are exhausted, subsequent requests are queued and automatically drained after the next refill. A new request can go before a queued one.

Each request of the session takes one token, also when the cache answers it. Its redirects and retries take none. Other values for the two options throw an `NLcURLError` (`ERR_VALIDATION`).

---

## Logging

### Log Levels

| Level | Priority | Description |
|-------|----------|-------------|
| `"debug"` | 0 | Verbose debugging information |
| `"info"` | 1 | General informational messages |
| `"warn"` | 2 | Warning conditions (default) |
| `"error"` | 3 | Error conditions |
| `"silent"` | 4 | No output |

### Logger Implementations

| Logger | Output | Format |
|--------|--------|--------|
| `ConsoleLogger` | stderr | `[nlcurl:component:level] message`, without `component` if there is none |
| `JsonLogger` | stderr | `{ timestamp, level, message, service, ...bindings }`, and `metadata` for additional arguments |
| `SILENT_LOGGER` | none | No-op |

```typescript
import { ConsoleLogger, JsonLogger, setDefaultLogger } from "nlcurl";

// Set process-wide default logger, for sessions that are created later
const logger = new ConsoleLogger("debug");
setDefaultLogger(logger);

// Or use JSON structured logging
setDefaultLogger(new JsonLogger("info", "my-service"));

// Child loggers inherit level and add bindings. ConsoleLogger prints only component
const childLogger = logger.child({ component: "auth" });
```

---

## Connection Pool

Connection pooling is managed internally per session. No option changes these values:

| Parameter | Value |
|-----------|-------|
| Max connections per origin | 6 |
| Max total connections | 64 |
| Idle timeout | 60,000ms (60s) |
| Max connection age | 300,000ms (5min) |
| Cleanup interval | 30,000ms (30s) |

A request reuses a connection only if the connection was opened with the same options for TLS (`insecure`, `stealth`, `tls`, `ech`), proxy, DNS, SSRF protection, HTTP version and browser profile, and with the same `host` header. Requests with different HTTP credentials (`auth`, `authorization` or `proxy-authorization`) can share a connection. `proxyAuth` counts as a part of the proxy. Options that are not applied count too, such as `ja3`, `akamai`, `headerOrder`, `ech.maxRetries` and the `dns` option of a request: a different value prevents the reuse of connections and cached responses.

**NTLM and Negotiate:** These logins can belong to the connection, so the server can treat later requests on it as logged in, whatever their credentials are. Use a separate session for each identity, send the steps one after the other over HTTP/1.1, and close the session after use. See [Negotiate/NTLM authentication](api.md#authconfig).

The cache is stricter. See **Security options** in [Cache Options](#cache-options).

HTTP/2 connections are multiplexed (shared across concurrent requests to the same origin). HTTP/1.1 connections are one-request-at-a-time. An HTTP/2 connection with an open stream is not closed by idle or age cleanup.

The number of connections never exceeds the limits, whatever their options are. A connection counts from the moment it starts to open until its socket has closed. When a limit is reached, the pool closes an idle connection to make room, also one of another origin when the total limit is reached. If all connections are in use, further requests wait and go on in the order in which they came, as far as the limits allow. Requests that wait use an HTTP/2 connection as soon as one is open and has a free stream. When the server's limit for parallel streams is reached, requests wait in the same way and do not open another connection. If that connection closes, they move to another one.

An HTTP/1.1 connection is in use until the response has arrived completely, even if nobody reads a streamed body. A streamed body that never ends keeps its connection. Call `response.body.destroy()` or abort the request when you no longer need it. This closes an HTTP/1.1 connection, and cancels only the one stream over HTTP/2.

---

## CLI Flags

Short flags can be joined, as in curl: `-kv` is `-k -v`, and `-XPOST` is `-X POST`. Long flags that take a value also accept `--flag=value`. Put `--` before a URL that starts with a dash. An unknown flag or a second URL stops the command with exit code 1, and nothing is sent.

**Exit codes:** 0 for a response with a 2xx status, 22 for a response with another status, and 1 for every error. With `-s`, a response always gives 0, whatever its status.

A URL without a scheme, such as `example.com` or `localhost:8080/path`, gets `https://`. A URL with a scheme other than `http` or `https`, such as `ftp://example.com/`, is refused with exit code 1, and nothing is sent.

### Request Options

| Flag | Short | Description |
|------|-------|-------------|
| `--request METHOD` | `-X` | HTTP method |
| `--header "Name: Value"` | `-H` | Add request header. The letter case of the name does not matter. If a name is repeated, only the last value is sent. A value without a colon is ignored. |
| `--data DATA` | `-d` | Request body (auto-promotes to POST, also after `-X GET`). Sent as written: `@file` does not read a file. Repeated values are joined with `&`, also across `--data-raw` and `--data-ascii`. Empty values before the first other one are left out, as in curl. Sent as `application/x-www-form-urlencoded` unless `-H` sets a content type. |
| `--data-raw DATA`, `--data-ascii DATA` | — | Same as `--data` |
| `--user-agent STRING` | `-A` | User-Agent header. Replaces one from `-H`. |
| `--output FILE` | `-o` | Write the response body to a file, byte for byte. Response headers are not written, also not with `-i`. |
| `--head` | `-I` | HEAD request. Add `-i` to print the response headers. |
| `--include` | `-i` | Include response headers in output |
| `--verbose` | `-v` | Verbose mode. Prints the request line (always as `HTTP/1.1`), `Host` and the headers from the flags to stderr, and the response headers to stdout before the body, unless `-o` is used. Headers of the browser profile and cookies of the jar are not shown. |
| `--silent` | `-s` | Suppress the message of `-o` and error messages. Errors in the form of the arguments, such as an unknown flag, a missing value or a missing URL, are still shown. An invalid value such as `--max-time 0` fails without a message unless `-S` is set. Also changes the exit code, see above. |
| `--show-error` | `-S` | Show the message of a failed request when `-s` is set |
| `--compressed` | — | Set the Accept-Encoding header to `gzip, deflate, br`, unless `-H` sets it |

### Impersonation

| Flag | Description |
|------|-------------|
| `--impersonate NAME` | Browser profile for TLS/H2 fingerprinting |
| `--ja3 STRING` | No effect |
| `--akamai STRING` | No effect |
| `--stealth` | Use custom stealth TLS engine |

### Connection

| Flag | Short | Description |
|------|-------|-------------|
| `--proxy URL` | `-x` | Proxy URL. See [Proxy Options](#proxy-options). |
| `--proxy-user USER:PASS` | `-U` | Proxy credentials. A value without a colon is ignored. |
| `--insecure` | `-k` | Skip TLS certificate verification |
| `--location` | `-L` | Follow redirects (default) |
| `--no-location` | — | Do not follow redirects |
| `--max-redirs N` | — | Maximum redirects (default: 20) |
| `--max-time SECS` | `-m` | Timeout for each phase in seconds, also with decimals (default: 30). 0 is refused. See [Timeout Options](#timeout-options). |
| `--http1.1` | — | Force HTTP/1.1 |
| `--http2` | — | Use HTTP/2 if the server selects it, otherwise HTTP/1.1. `http://` always uses HTTP/1.1 |

### Cookies

| Flag | Short | Description |
|------|-------|-------------|
| `--cookie STRING` | `-b` | Send cookies as `name=value` pairs, together with those of `-H "Cookie: ..."` and `-c`. A file name is not read. |
| `--cookie-jar FILE` | `-c` | Read/write cookies in Netscape format. The file has one more column than those of curl, so curl skips its cookies. NLcURL reads files of curl. |

### Meta

| Flag | Short | Description |
|------|-------|-------------|
| `--help` | `-h` | Show help text |
| `--version` | `-V` | Show version |
| `--list-profiles` | — | List available browser profiles |

---

## Environment Variables

| Variable | Description |
|----------|-------------|
| `HTTP_PROXY` / `http_proxy` | Proxy for HTTP requests |
| `HTTPS_PROXY` / `https_proxy` | Proxy for HTTPS requests |
| `ALL_PROXY` / `all_proxy` | Fallback proxy for HTTP and HTTPS requests without a proxy of their own |
| `NO_PROXY` / `no_proxy` | Comma-separated bypass list. Supports exact match, suffix match, and `*` alone (all). |
| `SSLKEYLOGFILE` | Path for NSS key log output (Wireshark-compatible TLS decryption). Only the standard engine writes it, not stealth TLS. It is read once, normally at the first connection of that engine. |

**NO_PROXY format:** Comma-separated list of hostnames or domains. A bare domain (`example.com`) and one with a leading dot (`.example.com`) both match the domain and all subdomains. The wildcard `*` bypasses the proxy for all URLs, but only as the whole value. An IPv6 address works with and without brackets (`[::1]` or `::1`). Ports and address ranges, such as `10.0.0.0/8`, do not match. Lowercase env vars take precedence over uppercase.

The `proxy` option takes precedence over these variables. WebSocket connections do not use a proxy.
