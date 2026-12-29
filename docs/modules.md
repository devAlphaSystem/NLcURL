# Module Reference

Architecture overview and internal module documentation for NLcURL.

---

## Architecture Overview

NLcURL is organized as a layered system of modules. The top-level entry point (`src/index.ts`) re-exports all public API surface. At the center sits `NLcURLSession`, which orchestrates the entire request lifecycle by delegating to specialized subsystems.

```
                  ┌─────────────────┐
                  │  Public API      │  get(), post(), createSession()
                  │  src/index.ts    │
                  └────────┬────────┘
                           │
                  ┌────────▼────────┐
                  │  NLcURLSession   │  Session state, config, pipeline
                  │  core/session.ts │
                  └────────┬────────┘
                           │
        ┌──────────────────┼──────────────────┐
        │                  │                  │
  ┌─────▼─────┐   ┌───────▼───────┐   ┌──────▼──────┐
  │ Middleware │   │    Cache      │   │  Cookies    │
  │ Interceptor│   │  HSTS         │   │  CookieJar  │
  │ Rate Limit │   │  Validation   │   │  PSL        │
  │ Retry      │   │               │   │             │
  └─────┬─────┘   └───────┬───────┘   └──────┬──────┘
        │                  │                  │
        └──────────────────┼──────────────────┘
                           │
                  ┌────────▼────────┐
                  │ ProtocolNego.   │  TLS engine, ALPN, Happy Eyeballs
                  │ http/negotiator │
                  └────────┬────────┘
                           │
              ┌────────────┼────────────┐
              │                         │
     ┌────────▼────────┐     ┌─────────▼─────────┐
     │  Connection Pool │     │   HTTPS Records   │
     │  http/pool.ts    │     │   dns/            │
     └────────┬────────┘     └───────────────────┘
              │
    ┌─────────┼─────────┐
    │                    │
┌───▼───┐          ┌────▼────┐
│  H1   │          │   H2    │
│ Client │          │  Client │
│ Encoder│          │  HPACK  │
│ Parser │          │  Frames │
└───┬───┘          └────┬────┘
    │                    │
    └─────────┬──────────┘
              │
    ┌─────────▼──────────┐
    │   TLS Engine        │
    │   Node / Stealth    │
    └─────────────────────┘
```

---

## Request Pipeline

When `session.get(url)` (or any request method) is called, the request passes through these stages in order:

1. **Input Validation** (`core/validation.ts`) — A closed session refuses the request with `ERR_SESSION_CLOSED`. Then the method, the body, the timeout and other option values are checked, the request is merged with the session defaults, its URL is resolved, and its header names and values are checked. A refused value gives `ERR_VALIDATION` before any network activity.

2. **Rate Limiting** (`middleware/rate-limiter.ts`) — If a rate limit is set and the current window has no request left, the request waits for the next window.

3. **Request Interceptors** (`middleware/interceptor.ts`) — Each registered `onRequest` interceptor is called sequentially. It sees the headers of the session and the caller, but no jar cookies, no automatic authorization or XSRF header, and no proxy from the environment. It can change the request, also its URL. If it changes the origin, the credentials of the request are removed.

4. **Target Checks** (`core/validation.ts`, `hsts/store.ts`) — The result of the interceptors is validated again, including the URL. If the session has `hsts` and the host has an active entry (via prior `Strict-Transport-Security` header or preload list), an `http://` URL is upgraded to `https://`. The optional SSRF rules are checked for the upgraded URL, and if no proxy is set, the proxy from the environment is chosen for it.

5. **Body Compression** (`utils/compression.ts`) — If `compressBody` is set and the string or binary body has at least 1024 bytes, the body is compressed with the specified algorithm (gzip, deflate, or br) and `Content-Encoding` is set. Skipped when the request already has a `Content-Encoding` header.

6. **Method Override** — If `methodOverride` is `"QUERY"`, the request is sent as `POST` with the header `X-HTTP-Method-Override: QUERY`. This does not depend on what the server supports.

7. **Credentials** (`core/auth.ts`, `cookies/jar.ts`) — The `Authorization` header is built from `auth` for the final URL and method, unless the request already has one that is not empty. Matching cookies from the jar are added to the `Cookie` header. A cookie of the caller or an interceptor replaces jar cookies with the same name. Domain, path, `Secure` and expiry decide which jar cookies match. The session treats every request as same-site, so `SameSite` does not hold cookies back. If `xsrfCookieName` is set, the XSRF header gets the value of that jar cookie over HTTPS, when the cookie is sent with the request and the header is not set already. The generated headers are validated too. Then an unknown browser profile gives `ERR_UNKNOWN_PROFILE`.

8. **Cache Evaluation** (`cache/store.ts`) — If the session has a cache, it is consulted for `GET` and `HEAD` requests. In the default cache mode, a fresh cached response goes to the response interceptors and is returned without a network request, and a stale response with an `ETag` or `Last-Modified` header triggers conditional revalidation via `If-None-Match` / `If-Modified-Since`. An entry matches only requests with the same security and route options and the same effective HTTP credentials. Cookies count only through `Vary`. With `only-if-cached` and no entry, the request ends here with a synthetic 504.

9. **Retry Loop** (`middleware/retry.ts`) — A body that is a stream, a native form or a `Blob` is read into a buffer first. If `retry.count` is above 0, steps 10 to 13 run in a retry loop. On failure (matching retryable conditions), the request starts again at its first URL with configurable delay, backoff, and jitter.

10. **Protocol Negotiation** (`http/negotiator.ts`) — Reuses a pooled connection that was opened with the same options, or opens a new one. For a new connection, it connects through the proxy or directly via Happy Eyeballs (system DNS + staggered IPv4/IPv6 connect). For HTTPS, it selects the TLS engine (Node.js built-in or stealth) and negotiates ALPN. Handles ECH, including its lookup in HTTPS records, and with `blockPrivateIPs`, checks the DNS results of a direct connection.

11. **HTTP Transport** (`http/h1/` or `http/h2/`) — The request is serialized and sent over the negotiated protocol. H1 encodes the request into one buffer and parses the response while it arrives. H2 uses multiplexed streams with HPACK header compression.

12. **Response Processing** — The response is decompressed and wrapped in `NLcURLResponse`. A streamed body has only the limit of five layers, a buffered one also has ratio and output limits. Each response, also a redirect, can update the HSTS store through `Strict-Transport-Security`. A 2xx or 3xx response to an unsafe method removes the cached responses of its URL. `Alt-Svc` headers are stored, unless `altSvc` is `false`.

13. **Redirect Following** — If a 301, 302, 303, 307 or 308 response with a `Location` header is received and `followRedirects` is enabled (default: true, max: 20), the redirect target URL is upgraded by HSTS and validated against `blockPrivateIPs` and `blockDangerousPorts` settings (SSRF protection). Then the `Set-Cookie` headers of the redirect update the cookie jar, and the request is sent to the new URL from step 10. After a 303, and after a 301 or 302 to a `POST`, it is a `GET` without a body. The jar cookies are chosen again for that URL, and so are an automatic XSRF header on the same origin and a proxy that comes from the environment. The cache is not consulted for a redirect target, and the final response is stored under its own URL if it can be cached. A redirect back to an earlier URL is followed. Above the limit, the request fails with `ERR_MAX_REDIRECTS`. The caller's cookies are sent again on the same origin. Cross-origin redirects strip them together with the authorization, proxy authorization and XSRF headers and the `auth` option. A redirect from HTTPS to HTTP gets no jar cookies. The `Referer` header follows the referrer policy. The effective SSRF flags continue into the connection layer.

14. **Digest, Cache and Cookies** (`core/auth.ts`, `cache/store.ts`, `cookies/jar.ts`) — With `auth` of the type `digest`, a 401 response is answered once if a Digest challenge comes first in it, for the URL that sent it and outside the retry loop. Then the `Set-Cookie` headers of the final response update the cookie jar. Cookies of an answered challenge and of retried responses are not stored. A 304 response to a revalidation is merged with the cached entry. Other buffered `GET` and `HEAD` responses are stored if the request and the response allow it.

15. **Response Interceptors** (`middleware/interceptor.ts`) — Each registered `onResponse` interceptor is called sequentially, allowing logging, metrics, or response transformation.

16. **Final Checks** — `integrity` is checked for a buffered body, but not for an empty one or a direct cache hit. Then `maxResponseSize` is checked for every buffered body, also from the cache. With `throwOnError`, a status outside 200–299 throws `HTTPError`, also for a cached response.

---

## Module Map

| Directory | Purpose |
|---|---|
| `src/core/` | Public API, session management, request/response types, authentication, validation, errors |
| `src/http/` | Protocol negotiation, connection pooling, body streams, form data, referrer policy, H1 and H2 implementations |
| `src/http/h1/` | HTTP/1.1 client, request encoder, response parser |
| `src/http/h2/` | HTTP/2 client, binary frame codec, HPACK compression |
| `src/tls/` | Node.js TLS engine, session caching, key log, ECH, public key pinning |
| `src/tls/stealth/` | Custom TLS 1.2/1.3 engine for fingerprint impersonation |
| `src/fingerprints/` | Browser profile database, JA3/JA4/Akamai fingerprinting |
| `src/fingerprints/profiles/` | Individual browser profile data files |
| `src/cookies/` | Cookie jar, Set-Cookie parser, public suffix list |
| `src/cache/` | RFC 9111 HTTP cache |
| `src/hsts/` | RFC 6797 HSTS store with preload entries from the caller |
| `src/dns/` | DNS-over-HTTPS, HTTPS RR, DNS cache |
| `src/proxy/` | HTTP CONNECT, HTTPS proxy, SOCKS4/5, proxy environment variables, proxy auth |
| `src/ws/` | WebSocket client, frame codec, permessage-deflate |
| `src/sse/` | Server-Sent Events parser and reconnecting client |
| `src/middleware/` | Interceptors, retry logic, rate limiting |
| `src/utils/` | Compression, encoding, integrity, logging, URLs, connection keys, Happy Eyeballs, buffers |
| `src/cli/` | Command-line interface, argument parsing, output formatting |

---

## Core

### `src/core/session.ts` — NLcURLSession

The central orchestrator. Holds all subsystem instances and executes the request pipeline.

**State managed:**
- `ProtocolNegotiator` — connection pooling and TLS engine selection
- `CookieJar` — per-session cookie storage
- `CacheStore` — HTTP response cache, if `cacheConfig` is set and not disabled
- `HSTSStore` — HSTS policy enforcement, if `hsts` is set and not disabled
- `InterceptorChain` — request/response interceptors
- `RateLimiter` — request throttling, after `setRateLimit()`
- `Logger` — the logger of the configuration, or the default logger

**Key methods:** `get()`, `post()`, `put()`, `patch()`, `delete()`, `head()`, `options()`, `query()`, `request()`, `close()`, `onRequest()`, `onResponse()`, `setRateLimit()`, `getCookies()`, `getCache()`, `getHSTS()`, `getAltSvc()`.

### `src/core/client.ts` — Convenience Functions

Exports `get`, `post`, `put`, `patch`, `del`, `head`, `request`, and `createSession`. Each one-shot function creates a temporary session, executes the request, and closes the session. With `stream: true`, the session closes when the body stream closes. `createSession` returns a persistent `NLcURLSession`.

### `src/core/request.ts` — Request Types

Defines the TypeScript types of requests and sessions:
- `NLcURLRequest` — full request options
- `NLcURLSessionConfig` — session-level defaults
- `TimeoutConfig` — per-phase timeouts (`connect`, `tls`, `response`, `total`)
- `RetryConfig` — retry policy (`count`, `delay`, `backoff`, `jitter`, `retryOn`)
- `RequestBody` — accepted body types
- `RequestTimings` — times in milliseconds (`dns`, `connect`, `tls`, `firstByte`, `total`). `connect` includes DNS and TLS, and `tls` is always 0
- `ProgressEvent` and `ProgressCallback` — upload and download progress
- `ServerSentEvent` — one event of an SSE stream
- `HttpMethod` — `GET | POST | PUT | PATCH | DELETE | HEAD | OPTIONS | QUERY`

`TLSOptions` is in `src/tls/types.ts`, and `AuthConfig` is in `src/core/auth.ts`.

### `src/core/response.ts` — NLcURLResponse

Wraps HTTP responses. Stores status code, headers (including raw header array), body buffer, and timing data.

**Properties:** `status`, `statusText`, `headers`, `rawHeaders`, `rawBody`, `body` (stream, if streamed), `url`, `redirectCount`, `httpVersion`, `timings`, `request` (URL and method of the request, its headers without those that the HTTP client adds, and TLS details).

**Accessors:** `ok`, `contentLength`, `contentType`, `etag`, `lastModified`, `cacheControl`, `contentRange`, `acceptRanges`.

**Methods:** `text()` (UTF-8 string), `json()` (parsed value), `getAll(name)` (all values for a header). `text()` and `json()` throw for a streamed response.

### `src/core/errors.ts` — Error Hierarchy

Base class `NLcURLError` extends `Error` with a `code` property and `toJSON()` serialization.

| Class | Code | Cause |
|---|---|---|
| `NLcURLError` | Any other code, such as `ERR_VALIDATION` | Generic library error |
| `TLSError` | `ERR_TLS` | Handshake failure or timeout, certificate issues, alert codes |
| `HTTPError` | `ERR_HTTP` | Non-2xx status (when `throwOnError` is true), or a connection that broke before the response was complete (`statusCode` is 0) |
| `TimeoutError` | `ERR_TIMEOUT` | No complete response in time (`phase` is `response`), or no free connection in time (`total`) |
| `ProxyError` | `ERR_PROXY` | Proxy connection or auth failure |
| `AbortError` | `ERR_ABORTED` | Request cancelled via AbortController |
| `ConnectionError` | `ERR_CONNECTION` | A `ws://` connection that does not open before its timeout |
| `ProtocolError` | `ERR_PROTOCOL` | HTTP/2 protocol violation or stream reset, or HTTP/1.1 was requested from a server that only offers HTTP/2 |

If the DNS lookup or the direct TCP connection of a request fails, the request rejects with the error of Node.js or with a plain `Error` that has the same kind of code, for example `ENOTFOUND`, `ECONNREFUSED` or `ETIMEDOUT`. A malformed HTTP/1.1 response rejects with a plain `Error`.

### `src/core/auth.ts` — Authentication

Builds the `Authorization` header. Supports these schemes:
- **Basic** — `base64(username:password)` encoding.
- **Bearer** — `Authorization: Bearer <token>` header.
- **Digest** — RFC 7616 challenge-response with MD5, SHA-256 and SHA-512-256, nonce counting, and qop handling. The session answers a 401 response once if a Digest challenge comes first in it. It reads an algorithm with a hyphen, such as SHA-256, only when the server puts it in quotes, and it uses the qop `auth`, not `auth-int`.
- **AWS SigV4** — AWS Signature Version 4 signing with region, service, access key, secret key, and optional session token. Only the `Authorization` header is set. The session does not send the `x-amz-date` and `x-amz-security-token` headers that the signature covers, and it signs the request as if the body were empty.
- **Negotiate** and **NTLM** — send the `token` of the caller. The session does not create or exchange tokens.

Exports `AuthConfig`, `DigestChallenge`, `buildAuthHeader(auth, context?)`, and `parseAuthenticateScheme(header)`.

### `src/core/validation.ts` — Input Validation

Validates request parameters before pipeline execution. Checks URL format, HTTP method, header names and characters, body types, timeout ranges, and retry and rate limit values. A proxy only has to be a non-empty string. `Map`, `Set`, numbers and booleans are refused as a body. Also provides `validateUrlSafety()` and `isPrivateIP()` for SSRF protection. With `blockDangerousPorts` and `blockPrivateIPs`, dangerous ports are blocked from URL/redirect targets, literal private/reserved IP hosts are rejected, and the same IP range logic is reused by Happy Eyeballs after DNS resolution.

---

## HTTP

### `src/http/negotiator.ts` — ProtocolNegotiator

The bridge between sessions and transport. Responsibilities:
- Selects TLS engine (Node.js `tls.connect` or stealth engine) based on `stealth` flag
- Offers only HTTP/1.1 in ALPN when `httpVersion` is `"1.1"`. Otherwise it offers the list of the profile, or HTTP/2 and HTTP/1.1
- Manages the `ConnectionPool`
- Performs Happy Eyeballs v2 (RFC 8305) for dual-stack address resolution. Addresses come from the system resolver, also when `dns.doh` is set
- Passes effective SSRF flags from request/session config so private/reserved resolved addresses are blocked before TCP connect. Behind a proxy, the proxy resolves the name, so only an address in the URL itself is checked
- Refuses ECH options and revocation lists that the selected TLS engine cannot apply, before it takes a connection
- Resolves HTTPS RR records for the ECH configuration of stealth connections. This needs `dns.doh` on the session, because Node.js cannot query them with the system resolver
- Stores `Alt-Svc` headers in an `AltSvcStore`. It does not switch to the alternative services
- Applies proxy tunneling: SOCKS for `socks4://` and `socks5://` proxy URLs, HTTP CONNECT for the others. Proxy credentials come from `proxyAuth`, not from the proxy URL
- Routes plain HTTP connections directly to a raw TCP socket (bypassing TLS)
- Sends a request once more on another connection when an HTTP/2 server ended it with error code 0 before the response was returned to the caller. With `stream`, that is when the headers arrive. A `POST` or `PATCH` is repeated only if GOAWAY says that the server did not process it

### `src/http/pool.ts` — ConnectionPool

Manages reusable TCP/TLS connections. The limits count by origin (`scheme://host:port`). A request gets only a connection with its own key, which `utils/connection-key.ts` makes from the origin, the security, route and protocol options, and the client certificate. HTTP credentials are not part of it, so the steps of an NTLM login can use one connection.

**Defaults:**
- Per-origin limit: 6 connections
- Total limit: 64 connections
- Idle timeout: 60 seconds
- Max connection age: 5 minutes
- Cleanup interval: 30 seconds

HTTP/2 connections are multiplexed — one connection handles concurrent streams. HTTP/1.1 connections are reused sequentially with keep-alive. An HTTP/2 connection with an open stream is not closed by idle or age cleanup. A connection is removed when its socket closes. The requested HTTP version is part of the key.

`acquire()` gives a request an open connection or a place to open one. When a limit is reached, it closes an idle connection with any key, or the request waits in a queue until a connection is free, its numeric timeout or `total` passes, its signal aborts or the session closes. A place is taken before the connection opens. It is free again when the attempt fails or when the socket has closed. Requests above the stream limit of an HTTP/2 connection wait in the same queue, so a connection that closes or is retired never holds a waiting request. Until the SETTINGS of the server arrive, a new HTTP/2 connection takes one request. After an HTTP/2 request that failed before its response and was not aborted, the connection takes no new requests and closes when its other streams have ended.

### `src/http/body-stream.ts` — Body stream

Creates the stream for a streamed response body and its decompressed form. A body that cannot be completed fails with the connection error, also for a reader that attaches later. A truncated HTTP/1.1 body gives its bytes before the error. Corrupt compressed data fails the stream with the error of the decompressor. Without an `error` listener, none of these failures ends the process. A body without any byte is an empty stream, whatever its `Content-Encoding` is. The file also decides which timeout limits a response and whether it covers a streamed body.

### `src/http/h1/client.ts` — HTTP/1.1 Client

HTTP/1.1 client implementation with buffered (`sendH1Request()`) and streaming (`sendH1StreamingRequest()`) modes. Manages request serialization via the encoder and response parsing via the parser. Supports chunked transfer encoding, `Content-Length` and connection-close body framing. It reports through `onDone` when the connection is free, which is when the whole response has arrived and not when the caller has read it.

### `src/http/h1/encoder.ts` — HTTP/1.1 Encoder

`encodeRequest()` serializes HTTP/1.1 requests to wire format. Detects body type (bytes, string, form, JSON object) and sets appropriate headers. Computes `Content-Length` for known-size bodies. The session reads `ReadableStream`, native `FormData`, `Blob` and `File` bodies into a buffer before the request is encoded. If caller-supplied headers include chunked `Transfer-Encoding`, the encoder removes `Content-Length`, so that a request never has both headers. It does not split the body into chunks, so callers should not set this header. The HTTP/2 client uses the same body encoding and default content types.

### `src/http/h1/parser.ts` — HttpResponseParser

State-machine HTTP/1.1 response parser.

**States:** `StatusLine` → `Headers` → `Body`, or `ChunkedBody` → `Trailers`, → `Complete`.

**Constraints:**
- Maximum header size: 256 KiB for the status line, headers and trailers together
- Maximum number of headers: 500
- Maximum body size: 128 MiB before decompression. A streamed body is not limited
- Supports chunked transfer encoding with trailer parsing. Trailer fields are added to the headers of a buffered response. A streamed response does not get trailers that arrive after its headers
- Handles `Content-Length` delimited and connection-close framing
- Unfolds obsolete header line folding (obs-fold per RFC 7230 §3.2.4)
- When a response has both `Transfer-Encoding` and `Content-Length`, `Transfer-Encoding` decides the framing and `Content-Length` is removed from `headers`, but not from `rawHeaders`
- Skips informational (1xx) responses. In the buffered mode, a 103 response with a `Link` header goes to `onEarlyHints`

### `src/http/h2/client.ts` — H2Client

HTTP/2 multiplexed client built on binary framing.

**Features:**
- SETTINGS exchange and acknowledgment
- Stream creation with one HEADERS frame per request. CONTINUATION frames are read, but not sent
- DATA frames with flow control (connection and stream windows)
- GOAWAY handling: accepted streams finish, and new requests use another connection
- WINDOW_UPDATE frame management
- RST_STREAM for stream cancellation
- PRIORITY frames of the browser profile. The bundled profiles have none
- MAX_CONCURRENT_STREAMS reported through `freeStreams`. The pool queues the requests above it
- PUSH_PROMISE rejection: closes the connection with GOAWAY and rejects all open requests with `ProtocolError`
- Header block size limit (1 MiB) across CONTINUATION frames to prevent memory exhaustion
- More than 100 RST_STREAM frames within a second close the connection
- A frame that is too large, a RST_STREAM, GOAWAY or WINDOW_UPDATE frame with an invalid length, and a header block that cannot be decoded, reject all open requests with `ProtocolError` and close the connection
- Informational (1xx) responses are skipped, also 103 Early Hints

### `src/http/h2/frames.ts` — HTTP/2 Frames

Reads and writes HTTP/2 frames of any type and defines the constants for frame types, flags and error codes. Has builders for the frames that the client sends: SETTINGS, WINDOW_UPDATE, HEADERS, DATA, GOAWAY, PING, and RST_STREAM.

### `src/http/h2/hpack.ts` — HPACK

HPACK header compression (RFC 7541).

**Components:**
- Static table: 61 predefined header entries
- Dynamic table: configurable max size with 32-byte per-entry overhead
- Huffman coding: encode and decode using the HPACK Huffman table
- Integer encoding: prefix-based variable-length integers
- Header representations: the decoder reads indexed fields, literals with and without indexing, and table size updates. The encoder writes indexed fields of the static table and literals with incremental indexing
- Decoder limits per header block: 256 KiB of decoded headers, where each field counts 32 bytes more, and 500 fields

Static table lookup maps and Huffman tables are precomputed once. Huffman decoding writes into a bounded buffer to avoid unnecessary array growth on hot paths.

### `src/http/alt-svc.ts` — Alt-Svc

`AltSvcStore` parses `Alt-Svc` response headers (RFC 7838). Extracts alternative protocol names, hosts, ports, and `ma` (max-age) values. Holds up to 1000 entries and can be saved and loaded with `toJSON()` and `loadJSON()`. The negotiator fills the store, unless the session has `altSvc: false`, and `session.getAltSvc()` returns it. Requests do not use the stored alternatives.

### `src/http/early-hints.ts` — Early Hints

`parseLinkHeader()` parses the `Link` header of an HTTP 103 Early Hints response into a list with `uri`, `rel`, `as`, `type` and `crossorigin`. It returns the links of every `rel` value. The `onEarlyHints` callback gets this list for buffered HTTP/1.1 requests.

### `src/http/form-data.ts` — FormData

Multipart form-data encoder (RFC 7578) with boundary generation and field and file parts. `encode()` returns the whole body as one buffer. A file part without a `contentType` gets `application/octet-stream`.

### `src/http/referrer-policy.ts` — Referrer Policy

`computeReferrer(from, to, policy)` returns the `Referer` value for the eight policies of the W3C Referrer Policy specification. `parseReferrerPolicy(header)` returns the last known policy of a `Referrer-Policy` header. The session uses both when it follows a redirect. The default policy is `strict-origin-when-cross-origin`.

---

## TLS

### `src/tls/node-engine.ts` — Node.js TLS Engine

Wraps Node.js `tls.connect`. Maps ALPN protocols, client certificates, CA certificates, revocation lists, session reuse, and server name indication. The TLS version is 1.2 or 1.3. A browser profile sets the TLS 1.2 cipher suites, the groups except ML-KEM, and the signature algorithms. The order of the TLS 1.3 cipher suites and of the extensions stays that of Node.js. Implements the `ITLSEngine` interface. An IP address is not sent as the server name. On a resumed session, it checks the pins and, unless `insecure` is set, the host name against the certificate of the first handshake. If a check fails, it drops the ticket.

### `src/tls/session-cache.ts` — TLS Session Cache

Caches TLS session tickets for the resumption of later connections. The standard engine resumes TLS 1.3 sessions, but not TLS 1.2 sessions. Early data (0-RTT) is not used. The standard engine makes a key from the server, all security options and the client certificate, and stores the server certificate with the ticket. The cache holds up to 256 entries for two hours by default.

### `src/tls/keylog.ts` — TLS Keylog

Writes TLS key material in NSS Key Log format for Wireshark/tcpdump decryption. Activated via `SSLKEYLOGFILE` environment variable or `setKeylogFile()` function. Only the standard engine writes to it, not the stealth engine.

### `src/tls/ech.ts` — Encrypted Client Hello

Parses ECH configurations (RFC 9849) and chooses the first supported entry. `ECHSender` holds the HPKE state (RFC 9180) of one handshake and encrypts the first and the second inner ClientHello with it. The ClientHello builder makes the messages. The file also exports helpers for GREASE data and retry configurations. The engine does not try again with the retry configurations of a server that rejects ECH.

### `src/tls/pin-verification.ts` — Public Key Pinning

Verifies TLS certificate public key pins in the format `sha256//` and a Base64 value. Extracts the SubjectPublicKeyInfo from the peer certificate, computes its SHA-256 hash, and compares against the configured pin set. Fails closed on mismatch.

### `src/tls/constants.ts` — TLS Constants

Defines the TLS protocol constants: protocol versions, cipher suite identifiers, extension types, named groups, signature algorithms, certificate compression algorithms, GREASE values, alert codes, handshake message types, and content types. `SAFE_DEFAULT_CIPHERS` lists the cipher suites with forward secrecy and AEAD.

### `src/tls/types.ts` — TLS Types

TypeScript interfaces for the TLS subsystem: `ITLSEngine`, `TLSConnectOptions`, `TLSOptions`, `TLSSocket`, and `TLSConnectionInfo`.

---

### Stealth TLS Engine — `src/tls/stealth/`

A TLS 1.2/1.3 client with its own handshake and record layer. It does not use the TLS stack of Node.js, so the ClientHello can follow a browser profile, including the order of cipher suites and extensions and the GREASE values. The cryptographic operations come from `node:crypto`.

### `src/tls/stealth/engine.ts` — StealthTLSEngine

Implements `ITLSEngine`. Performs the TLS handshake on the TCP socket of the caller, or opens one. Without a profile, it uses `DEFAULT_PROFILE`. The handshake ends at the timeout (30 seconds by default) or when the request is aborted. Routes to TLS 1.3 or 1.2 handshake based on server negotiation. Manages post-handshake sequence number handoff and trailing data forwarding between the handshake and application data phases. Accepts an optional `TLSSessionCache` and stores the tickets of NewSessionTicket messages (RFC 8446 §4.6.1) in it, but does not resume sessions. Changes the traffic keys after a KeyUpdate message. Refuses `tls.crl`. The options `tls.ca`, `cert`, `key`, `passphrase` and `pfx` have no effect in this engine.

### `src/tls/stealth/client-hello.ts` — ClientHello Builder

Constructs binary ClientHello messages from browser profiles. Controls: cipher order, extension order, named groups, signature algorithms, ALPN, compression methods, session tickets, key share groups, supported versions, GREASE values, ECH extension placement, padding.

With an ECH configuration, it makes an inner and an outer ClientHello from the same message. The inner one has the real hostname and offers TLS 1.3 only. The outer one has the public name of the configuration and carries the encrypted inner one. After a HelloRetryRequest, it copies the first ClientHello with the requested key share and the cookie, and encrypts the inner one again. The file also has the ECDHE key exchange of both handshakes (X25519, P-256, P-384 and P-521). An ML-KEM group of a profile is listed in the supported groups, but gets no key share.

### `src/tls/stealth/certificate.ts` — Server Certificates

Checks the server certificate for both handshakes. It parses the certificate list, checks the hostname against `subjectAltName`, checks the validity dates, and follows the chain from the leaf to a trusted root. Each certificate on that path must name its issuer and carry a valid signature by the issuer's key. Every issuer on the path that comes from the server must be a CA (`basicConstraints CA:TRUE`) within its validity dates. The trusted roots are the ones bundled with Node.js, except those that have expired. The path ends at a trusted root that signed the current certificate, so later certificates in the list are not used. SPKI pins are checked last.

It also verifies the signature that proves the private key: CertificateVerify in TLS 1.3 and ServerKeyExchange in TLS 1.2. The ClientHello must have offered the signature scheme, and the scheme must fit the type of the key. In TLS 1.3 an ECDSA scheme must also fit the curve.

It also reads CompressedCertificate messages (RFC 8879) with Brotli. The algorithm must be in the ClientHello, and the output must have the declared length. The result goes through the same checks as an uncompressed Certificate.

`insecure` skips the hostname, the validity dates and the chain. It does not skip pins.

### `src/tls/stealth/certificate-constraints.ts` — CA Limits

Reads the limits of each CA on the path from the DER data, because Node.js does not expose them. It enforces the path length limit, `keyCertSign` and the name constraints for DNS names, IP addresses, URIs, email addresses and directory names (RFC 5280). A certificate with an unknown critical extension, or with a constraint that cannot be read or compared, is refused. Certificates for a new key of the same CA do not count for the path length.

### `src/tls/stealth/handshake.ts` — TLS 1.3 Handshake

Client side of the TLS 1.3 handshake (RFC 8446).

Handles: key share negotiation, one HelloRetryRequest (re-sends the ClientHello with the requested key share and cookie), the ECH confirmation of the server, CertificateVerify signature verification, Finished message MAC, and TLS 1.2 downgrade detection (delegates to `tls12-handshake.ts` when the server negotiates TLS 1.2). The server must send EncryptedExtensions, one Certificate or CompressedCertificate, CertificateVerify and Finished in this order. A CertificateRequest may come before the certificate. The client answers it with an empty certificate list, because the stealth engine does not send client certificates. A missing, repeated or misplaced message fails the handshake, also with `insecure`. CertificateVerify does not accept RSA PKCS#1 v1.5 or SHA-1 signatures. The version, cipher suite, group and extensions of the ServerHello must be in the ClientHello, and the downgrade markers of RFC 8446 section 4.1.3 are refused. If the server does not confirm ECH, the handshake stops before the client sends anything else. Uses a persistent `HandshakeRecordReader` that buffers TCP segments continuously to prevent data loss between read operations. `HandshakeResult` includes `masterSecret` and `clientFinishedHash` for the session tickets of TLS 1.3, and the sequence numbers with which the application data of TLS 1.2 starts.

### `src/tls/stealth/key-schedule.ts` — Key Schedule

TLS 1.3 key derivation (RFC 8446 §7).

Functions: `hkdfExtract`, `hkdfExpandLabel`, `deriveSecret`, `deriveHandshakeKeys`, `deriveApplicationKeys`, `computeFinishedVerifyData`, `deriveResumptionMasterSecret`, `derivePSK`. Supports SHA-256 and SHA-384 hash algorithms. Derives the handshake, application, and resumption secrets.

### `src/tls/stealth/record-layer.ts` — Record Layer

TLS record encoding and decoding, and the encryption of TLS 1.3 records. Handles AEAD encryption (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305), nonce construction (XOR of implicit IV and sequence number), and content type byte appending. The TLS 1.2 record encryption is in `tls12-handshake.ts` for the handshake and in `engine.ts` for the application data. `engine.ts` also splits data above 16384 bytes into several records.

### `src/tls/stealth/tls12-handshake.ts` — TLS 1.2 Handshake

TLS 1.2 handshake implementation for servers that do not support 1.3. Implements ECDHE key exchange (X25519, P-256, P-384, P-521), ServerKeyExchange signature verification, PRF-based key derivation, ChangeCipherSpec transition, Extended Master Secret (RFC 7627), NewSessionTicket transcript inclusion, and 6 cipher suites: TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256.

When both client and server negotiate the `extended_master_secret` extension, the master secret is computed using a hash of the handshake messages up to ClientKeyExchange instead of client/server randoms, per RFC 7627. The server must send Certificate, ServerKeyExchange and ServerHelloDone in this order. A CertificateStatus can come after the first of them, and a CertificateRequest after the second. The client answers a CertificateRequest with an empty certificate list. The key of the certificate must sign the ServerKeyExchange, also with `insecure`. Certificate checks are the same as in the TLS 1.3 path, except its limit of ten certificates. Handshake messages can share a record or continue in the next one. Encrypted Finished records use the original content type (HANDSHAKE) rather than APPLICATION_DATA, matching TLS 1.2 record layer semantics. Sequence numbers are correctly handed off to the application data phase.

---

## Fingerprints

### `src/fingerprints/database.ts` — Profile Database

Registry of 39 browser profiles. Each of the five browsers also has a `_latest` alias, so `listProfiles()` returns 44 names. Each profile contains a `TLSProfile` (cipher suites, extensions, named groups, ALPN), an `H2Profile` (SETTINGS, connection window update, pseudo-header order, PRIORITY frames), and a `HeaderProfile` (default header order and values).

**Functions:**
- `getProfile(name)` — returns a `BrowserProfile` or `undefined`. Letter case, dashes, underscores and spaces in the name are ignored. It also accepts the name of a browser alone, such as `chrome`, for its latest version
- `listProfiles()` — returns all profile names

**Default profile:** `DEFAULT_PROFILE` is the same as `chrome_latest` (alias for the highest Chrome version). The stealth engine uses it when a request names no profile. The standard engine then uses the settings of Node.js.

### `src/fingerprints/profiles/` — Profile Data

One file for each browser: `chrome.ts`, `edge.ts`, `firefox.ts`, `safari.ts`, and `tor.ts`. The Edge profiles use the TLS and HTTP/2 data of the Chrome version that they are based on.

### `src/fingerprints/types.ts` — Profile Types

Defines `BrowserProfile`, `TLSProfile`, `H2Profile`, `HeaderProfile`, and related interfaces. Used by the database, TLS engines, and HTTP clients.

### `src/fingerprints/ja3.ts` — JA3 Fingerprinting

Computes the JA3 fingerprint string (`ja3String()`) and its MD5 hash (`ja3Hash()`) from a `TLSProfile`. JA3 format: `TLSVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats`. GREASE values are excluded.

### `src/fingerprints/ja4.ts` — JA4 Fingerprinting

Computes a JA4-style fingerprint (`ja4Fingerprint()`) and its first section (`ja4aSection()`) from a `TLSProfile`. The result differs from other JA4 tools: it has an underscore before the ALPN value, and its last hash includes the SNI and ALPN extensions.

### `src/fingerprints/akamai.ts` — Akamai Fingerprinting

Computes Akamai-style HTTP/2 fingerprint from an `H2Profile`. Format encodes SETTINGS frame values, WINDOW_UPDATE size, PRIORITY frame parameters, and the pseudo-header order. It writes the pseudo-header names in full and leaves the PRIORITY field empty when there are no such frames, where the usual notation has `m,a,s,p` and `0`.

### `src/fingerprints/extensions.ts` — TLS Extension Builders

18 functions that build binary TLS extension data for ClientHello construction: `server_name`, `supported_versions`, `signature_algorithms`, `key_share` (a placeholder that the ClientHello builder fills), `supported_groups`, `ec_point_formats`, `application_layer_protocol_negotiation`, `session_ticket`, `extended_master_secret`, `renegotiation_info`, `compress_certificate`, `delegated_credentials`, `record_size_limit`, `psk_key_exchange_modes`, `status_request`, `padding`, `application_settings`, `encrypted_client_hello` (GREASE).

---

## Cookies

### `src/cookies/jar.ts` — CookieJar

RFC 6265 cookie jar implementation.

**Limits:**
- Max cookies: 3000
- Max per domain: 180
- Max cookie size: 4096 characters for the name and the value together, for `Set-Cookie`. Cookies from a file are not checked
- Max `Set-Cookie` headers per response: 50
- Max per request: 150 cookies. Above 8190 bytes, cookies are left out, but not the first one
- Eviction: LRU (least recently used). At the total limit, the domain with the most cookies loses one

**Security enforcement:**
- `__Host-` prefix: requires Secure, no Domain, and the effective path `/`
- `__Secure-` prefix: requires Secure
- `SameSite` attribute: Lax default. It holds cookies back only when `getCookieHeader()` gets `isSameSite: false`
- `HttpOnly` flag: stored and sent. `all()` leaves these cookies out unless `includeHttpOnly` is set
- Domain scope: rejects recognized public suffix domains in `Set-Cookie`. It can miss the Punycode form of a suffix with several labels. Cookies from a file are not checked. A cookie without `Domain` is host-only: it matches only the exact host, and its row in a Netscape file has the subdomain flag `FALSE`

**Features:** `setCookies(headers, url, rawHeaders?)`, `getCookieHeader(url, context?)` (optional context for `SameSite`: `isSameSite`, `type`, `method`. `siteOrigin` has no effect), `all(options?)`, `size`, `toNetscapeString()`, `loadNetscapeString(text)`, `clear()`, `clearDomain(domain)`.

### `src/cookies/parser.ts` — Set-Cookie Parser

Parses `Set-Cookie` header values into structured cookie objects. Handles attributes: `Expires`, `Max-Age`, `Domain`, `Path`, `Secure`, `HttpOnly`, `SameSite`, `Partitioned`. Resolves default path from request URL. Limits `Max-Age` to 400 days. Sets `hostOnly` when there is no `Domain` attribute. Rejects `SameSite=None` cookies that lack the `Secure` flag (RFC 6265bis §4.1.2.7).

### `src/cookies/public-suffix.ts` — Public Suffix List

Trie-based lookup of the Mozilla Public Suffix List. `isPublicSuffix()` decides which `Domain` values the cookie parser refuses. `getRegistrableDomain()` returns the registrable domain of a host. Handles exception rules (e.g., `!www.ck`) and wildcard rules (e.g., `*.ck`). The trie is built lazily on first lookup so importing the cookie subsystem does not pay the PSL construction cost.

### `src/cookies/psl-data.ts` — PSL Data

Generated Public Suffix List data, updated via `scripts/update-psl.ts`. Current bundled snapshot: 2026-07-06, 10,228 rules.

---

## Cache

### `src/cache/store.ts` — CacheStore

RFC 9111 HTTP response cache.

**Defaults:**
- Max entries: 1000
- Max total size: 50 MiB
- Eviction: LRU

**Cache modes (per-request):**
- `default` — standard cache behavior: serve fresh, revalidate stale
- `no-store` — bypass cache entirely. An unsafe method still removes the entries of its URL after a 2xx or 3xx response
- `no-cache` — always revalidate before serving
- `force-cache` — serve a cached response without revalidation, also a stale one
- `only-if-cached` — return cached response, also a stale one, or 504. Without an enabled cache, a session ignores this mode, as it does the others, and sends the request

**Features:**
- Stores responses to `GET` and `HEAD` requests, except 206 and 304 responses
- Freshness calculation from `Cache-Control` (max-age, s-maxage, must-revalidate, no-cache, no-store) and `Expires`. Without them, a response with `Last-Modified` stays fresh for 10% of its age, up to 24 hours
- `stale-while-revalidate`, `stale-if-error` and `immutable` are parsed, but a session does not use them. `lookup()` reports `stale-while-revalidate`
- `s-maxage` takes priority over `max-age` for freshness
- Multi-variant `Vary` support — stores multiple response variants per URL
- Separate variants for each set of security and route options, `host` and effective HTTP credentials
- Age header included in responses served directly from cache (initial age + resident time). A 304 starts the resident time again, but keeps the initial age
- Responses served directly from cache include zeroed network timings because no DNS, TCP, TLS, or origin response wait occurred
- Request-side `Cache-Control` honored: `max-age`, `min-fresh`, `max-stale`, `no-store`, `no-cache`
- Conditional revalidation via `If-None-Match` (ETag) and `If-Modified-Since`
- Automatic invalidation on unsafe methods (POST, PUT, PATCH, DELETE) when the response status is 2xx or 3xx
- LRU eviction across variants when the entries exceed `maxEntries` or the total size exceeds `maxSize`. A single body above `maxSize` is still stored
- A session does not store streamed responses. A streamed request that is served from the cache gets a readable `body`
- After a redirect, the final response is stored under its own URL if it can be cached

### `src/cache/types.ts` — Cache Types

TypeScript types `CacheEntry`, `CacheConfig`, `CacheMode`, `CacheDirectives`, and related types.

---

## HSTS

### `src/hsts/store.ts` — HSTSStore

RFC 6797 HSTS implementation.

**Behavior:**
- Stores `Strict-Transport-Security` directives (max-age, includeSubDomains) of HTTPS responses
- Automatically upgrades `http://` to `https://` for known hosts
- Respects `includeSubDomains` for subdomain matching
- `max-age=0` removes the entry
- IP addresses are ignored in headers and lookups (HSTS is domain-only)
- Preload entries can be supplied at construction (20-year expiry). There is no built-in list
- Policies can be saved and loaded with `toJSON()` and `loadJSON()`

### `src/hsts/types.ts` — HSTS Types

Interfaces for `HSTSEntry`, `HSTSConfig`, and `HSTSPreloadEntry`.

---

## DNS

### `src/dns/doh-resolver.ts` — DoH Resolver

DNS-over-HTTPS resolver (RFC 8484). The session uses it only for HTTPS records. The addresses of its connections come from the system resolver.

- Supports GET (base64url query parameter) and POST (binary body, the default) methods
- Bootstrap mode (on by default) for resolving the DoH server's own address with the system resolver
- Uses EDNS(0) with padding by default for improved DNS privacy
- Configurable timeout (default: 5000 ms)
- Returns A, AAAA, HTTPS, and SVCB records

### `src/dns/https-rr.ts` — HTTPS RR Resolver

Resolves HTTPS resource records (RFC 9460). Extracts SVCB parameters: ALPN protocols, IPv4/IPv6 hints, ECH configuration data, port, and priority. ECH configs are used by the stealth TLS engine for Encrypted Client Hello. The session does not use the other parameters. The lookup needs a DoH server (`dns.doh` on the session), because Node.js cannot query HTTPS records with the system resolver. Without one, the result is `null`.

### `src/dns/cache.ts` — DNS Cache

In-memory DNS response cache with LRU eviction. Each `DoHResolver` has its own.

**Defaults:**
- Max entries: 500
- Min TTL: 30 seconds
- Max TTL: 86400 seconds (24 hours)
- `pinning`: on. While an A or AAAA entry is stored, `set()` refuses an address that was not in its first answer

### `src/dns/codec.ts` — DNS Codec

Encodes DNS queries to wire format and decodes responses. Supports A, AAAA, HTTPS, and SVCB record types. Implements label encoding, the reading of compressed domain names, and SVCB parameter parsing (ALPN, port, ECHConfig, IPv4/IPv6 hints). `buildDNSQuery()` accepts an optional `edns` parameter for EDNS(0) OPT records (RFC 6891) with UDP payload size, DNSSEC OK bit, and padding option (RFC 7830).

### `src/dns/types.ts` — DNS Types

Interfaces `DNSRecord`, `SVCBRecord`, `ResolvedAddress`, `DoHConfig`, and `DNSConfig`, and the constants `RTYPE`, `RCLASS`, and `SvcParamKey`.

---

## Proxy

### `src/proxy/env-proxy.ts` — Environment Proxy

Resolves proxy settings from environment variables: `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` (and lowercase variants, which come first). An entry of `NO_PROXY` matches a host name with all its subdomains, with or without a leading dot, or one exact IP address. An IPv6 address works with and without brackets, as in `[::1]` or `::1`. `*` alone turns the proxy off for every host. Patterns such as `*.example.com` and CIDR notation are not supported.

### `src/proxy/http-proxy.ts` — HTTP Proxy

Implements HTTP CONNECT tunneling through HTTP/HTTPS proxies, for `https://` and `http://` targets. Sends `CONNECT host:port` to the proxy, with Basic credentials if there are any, and reads the 200 response. The negotiator then starts end-to-end TLS on the socket for an `https://` target.

### `src/proxy/socks.ts` — SOCKS Proxy

SOCKS4a and SOCKS5 (RFC 1928) client implementation. The proxy resolves the host name.

- SOCKS4: always uses the SOCKS4a form, which sends the target as a name, also an IPv4 address. A proxy without SOCKS4a support refuses it
- SOCKS5: sends an IPv6 address as an address and every other target as a name, with optional username/password authentication

### `src/proxy/auth.ts` — Proxy Authentication

Exported helper functions that parse `Proxy-Authenticate` and build `Proxy-Authorization` header values. Supports Basic and Digest authentication schemes. Digest implementation includes MD5 and, if the proxy puts the name in quotes, SHA-256, nonce counting, and the qop (quality of protection) `auth`. The HTTP proxy connections of the session do not use these helpers and send only Basic credentials.

---

## WebSocket

### `src/ws/client.ts` — WebSocketClient

WebSocket client (RFC 6455) extending `EventEmitter`.

**Features:**
- TLS fingerprint impersonation for `wss://` (`impersonate`, `stealth`). The upgrade request does not get the headers of the profile
- Automatic masking of client frames (required by RFC)
- Answers pings with pongs while the connection is open. It does not send pings by itself
- Clean close handshake (close frame exchange)
- `close()` during the connection attempt cancels it
- A frame error that the client detects, text that is not UTF-8, broken compressed data or a message that is too large closes the connection with code 1002, 1007 or 1009
- A failed connection gives `error` and then `close` with code 1006. `close` fires only once for each client
- `close()` on an open connection waits for the close frame of the server or the end of the connection. After 30 seconds, the client ends the connection, and `close` fires with code 1006. Messages, pings and pongs can still arrive until `close` fires
- Binary and text message support
- Per-message deflate compression (RFC 7692) via `compress` option
- Messages are delivered in the order in which they arrive, also when they are compressed
- Subprotocol negotiation via `protocols` option

**Events:** `open`, `message(data, isBinary)`, `close(code, reason)`, `error(error)`, `ping(data)`, `pong(data)`.

**Methods:** `sendText(data)`, `sendBinary(data)`, `ping(data?)`, `close(code?, reason?)`.

**Validation:** On an open connection, close codes are restricted to `1000` or `3000`–`4999`; any other integer throws `ERR_WS_INVALID_CLOSE_CODE`. Custom headers are rejected if they contain CR, LF, or NUL characters.

**Properties:** `state`, `protocol` (negotiated subprotocol), `url`.

### `src/ws/frame.ts` — WebSocket Frames

Encodes and decodes WebSocket frames (RFC 6455 §5). Handles fin bit, opcode, masking, payload length (7-bit, 16-bit, 64-bit), and control frame validation. Control frames (ping, pong, close) are validated to have payloads ≤ 125 bytes per RFC 6455 §5.5. A received frame can have at most 128 MiB. The client limits a received fragmented message to 64 MiB.

### `src/ws/permessage-deflate.ts` — Per-Message Deflate

Implements the permessage-deflate WebSocket extension (RFC 7692). Offers `client_max_window_bits` in the upgrade request and applies the parameters of the server's answer: `server_max_window_bits`, `client_max_window_bits`, `server_no_context_takeover`, `client_no_context_takeover`. One instance can compress only one message at a time. The client waits for this when it receives messages, but not when it sends them, so compressed messages that are sent at the same time can be mixed up.

---

## Server-Sent Events

### `src/sse/parser.ts` — SSEParser

Incremental parser for WHATWG Server-Sent Events streams. Handles UTF-8 BOM stripping, CRLF boundaries across chunks, comments, `event`, `data`, `id`, and `retry` fields. Enforces a maximum of 65,536 characters for a line and 1,048,576 characters for the data of an event, where each `data` line counts one more.

Exports `parseSSEStream()` to consume a Node.js readable stream and yield parsed `ServerSentEvent` objects as an async generator.

### `src/sse/client.ts` — SSEClient

EventEmitter-based SSE client with automatic reconnection after a lost stream, tracking of the last `id` that is not empty and came with data, server-provided retry delay support, and terminal handling for status 204 and 4xx statuses other than 408 and 429. The default delay is 3 seconds, and the number of reconnections has no limit by default. The caller provides the `fetch` implementation so the client can be wired to NLcURL or another transport.

---

## Middleware

### `src/middleware/interceptor.ts` — Interceptor Chain

Manages ordered sequences of request and response interceptors. Interceptors are functions, async or not, that receive the request/response and return it or a modified version. They execute sequentially in registration order.

### `src/middleware/retry.ts` — Retry Logic

Configurable retry with:
- **Count**: maximum retry attempts. A session uses the retry loop only with a value above 0. The one resend over HTTP/2 does not depend on it. `withRetry()` itself has the default 3
- **Delay**: base delay between retries (default: 1000 ms)
- **Backoff**: `linear` (delay × retry number) or `exponential` (delay × 1, 2, 4, up to 32; default)
- **Jitter**: random 0–jitter ms added to each delay (default: 200 ms)
- **Retry-After**: the wait that the server asks for, up to 5 minutes, is added to the delay
- **Default retryable conditions**: status 429, 500, 502, 503, 504; `TLSError`; `TimeoutError`; `ConnectionError`; `ProtocolError` with the HTTP/2 error codes 1, 2, 7, 8, 11 and 13. Node.js errors such as `ECONNREFUSED` and `HTTPError` need a `retryOn` function
- **Never retried**: aborted requests and validation errors

### `src/middleware/retry-after.ts` — Retry-After

Parses the `Retry-After` response header. Handles both delay-seconds format (`Retry-After: 120`) and HTTP-date format (`Retry-After: Mon, 01 Dec 2025 16:00:00 GMT`). Returns the number of milliseconds to wait.

### `src/middleware/rate-limiter.ts` — Rate Limiter

Token bucket rate limiter. Limits the number of requests within a time window. All tokens come back together when the window has passed. Requests that exceed the limit wait until then.

**Configuration:** `maxRequests` (tokens per window) and `windowMs` (window duration in milliseconds).

---

## Utilities

### `src/utils/encoding.ts` — Encoding

Multi-layer response body decompression. Supports gzip, deflate, brotli, and zstd. zstd needs a Node.js version that has it. Without it, and for an unknown encoding, that layer stays as it is. Reads the `Content-Encoding` header and applies the appropriate decompressor(s). A streamed body gets one decompressor per supported layer. Handles up to 5 layers (e.g., `gzip, br`), rejects buffered decompression ratios above 100:1 for inputs of at least 1024 bytes, and caps buffered gzip/deflate/brotli output at 256 MiB per layer. Streamed bodies have only the limit of 5 layers.

### `src/utils/compression.ts` — Body Compression

`compressBody()` compresses request bodies with gzip, deflate, or brotli. `shouldCompress()` is true for bodies of at least 1024 bytes. The session uses both and sets the `Content-Encoding` header on the outgoing request.

### `src/utils/integrity.ts` — Subresource Integrity

`verifyIntegrity(body, integrity)` compares a body with the hashes of an SRI string (`sha256-`, `sha384-` or `sha512-` and a Base64 or Base64url value). Only the hashes with the strongest algorithm in the string count, and one of them must match. Options after a `?` and entries in another format are ignored, and a string without a valid entry does not match.

### `src/utils/logger.ts` — Logger

Logging system with 4 levels: `debug`, `info`, `warn`, `error`. The level `silent` turns a logger off.

**Implementations:**
- `ConsoleLogger` — writes to `process.stderr` with format `[nlcurl:level] message`. The default logger is a `ConsoleLogger` with the level `warn`
- `JsonLogger` — writes JSON lines to `process.stderr` with `timestamp`, `level`, `message`, `service`, the bindings, and extra arguments as `metadata`
- `SILENT_LOGGER` — discards all output

### `src/utils/happy-eyeballs.ts` — Happy Eyeballs v2

RFC 8305 address sorting and connection racing. Resolves the host with the system resolver, or with a `DoHResolver` if the caller passes one (the session does not). Interleaves IPv6 and IPv4 addresses, starting with the family of the first result, and races connections with a 250 ms stagger delay. Returns the first successful connection. The connection attempts end after 30 seconds by default. The DNS lookup before them has no limit. When `blockPrivateIPs` is enabled, literal IP hosts and all resolved addresses are checked against private/reserved ranges before TCP connect; if no safe address remains, `ERR_BLOCKED_ADDRESS` is thrown.

### `src/utils/url.ts` — URL Utilities

URL parsing, base URL resolution, query parameters, origin extraction, and the host names for certificates and SNI.

### `src/utils/connection-key.ts` — Connection Key

Makes two keys. `transportKey` decides whether a request can use an open connection or a TLS session ticket. It does not include HTTP credentials. `cacheIdentity` decides whether a request can use a cached response. It adds `proxy-authorization` and the effective server credentials to the first key, but not cookies. An `authorization` header normally takes precedence over `auth` there. For the generated headers of Digest and SigV4, `auth` counts. Each key is an HMAC-SHA256 of the options with a random key of the process, so it does not reveal credentials. It also copies `tls`, `ech`, `dns`, `auth` and `proxyAuth` of the request or the session, and `headerOrder` of the request, at the start of a call, so that a later change inside these objects has no effect on that request.

### `src/utils/buffer-reader.ts` — BufferReader

Sequential big-endian buffer reader for TLS protocol parsing. Methods: `readUInt8`, `readUInt16`, `readUInt24`, `readUInt32`, `readBytes(n)`, `readVector8`, `readVector16`, `readVector24` (data with a length prefix), `peek(n)`, `skip(n)`, `seek(position)`, `subReader(n)`. Properties: `position`, `remaining`, `length`, `buffer`.

### `src/utils/buffer-writer.ts` — BufferWriter

Sequential big-endian buffer writer for TLS and HTTP/2 data. Methods: `writeUInt8`, `writeUInt16`, `writeUInt24`, `writeUInt32`, `writeBytes`, `writeVector8`, `writeVector16`, `writeVector24` (data with a length prefix), `reserve`, `patchUInt16`, `patchUInt24`, `toBuffer`.

---

## CLI

### `src/cli/index.ts` — CLI Entry Point

Main CLI entry point. Parses arguments, sends one request with `request()`, and outputs the result or writes the body to a file (`-o`). Supports auto-HTTPS (puts `https://` before a host with or without a port, and refuses schemes other than `http` and `https`), cookie jar file persistence (`-c`, reads the file if it exists and writes it after the response), and verbose mode (`-v`). The exit code is 1 for an error, and 22 for a status outside 200–299 unless `-s` is set.

### `src/cli/args.ts` — Argument Parser

Parses the command-line flags into a structured options object. Joined short flags such as `-kv` are split first. An unknown flag, a missing value at the end, a value on a flag that takes none, or a second URL throws an error, and the CLI prints it and exits with code 1 without sending the request.

**Flags:**
| Flag | Alias | Purpose |
|---|---|---|
| `--request` | `-X` | HTTP method |
| `--header` | `-H` | Custom header (repeatable) |
| `--data`, `--data-raw`, `--data-ascii` | `-d` | Request body. Repeated values are joined with `&` |
| `--user-agent` | `-A` | User-Agent header |
| `--output` | `-o` | Write response body to file |
| `--head` | `-I` | Send a HEAD request |
| `--include` | `-i` | Include response headers in output |
| `--verbose` | `-v` | Show detailed request/response |
| `--silent` | `-s` | Suppress the message of `-o` and request errors, but not errors in the form of the arguments and the output of `-v` |
| `--show-error` | `-S` | Show the message of a failed request when `-s` is set |
| `--compressed` | | Send `Accept-Encoding: gzip, deflate, br`, unless `-H` sets the header |
| `--impersonate` | | Browser profile name |
| `--stealth` | | Use stealth TLS engine |
| `--ja3` | | JA3 fingerprint string. Accepted, but has no effect on the connection |
| `--akamai` | | Akamai HTTP/2 fingerprint string. Accepted, but has no effect on the connection |
| `--list-profiles` | | Print all browser profiles and exit |
| `--proxy` | `-x` | Proxy URL |
| `--proxy-user` | `-U` | Proxy credentials (user:password) |
| `--insecure` | `-k` | Skip TLS certificate verification |
| `--location` | `-L` | Follow redirects (default) |
| `--no-location` | | Do not follow redirects |
| `--max-redirs` | | Maximum redirects to follow (default: 20) |
| `--max-time` | `-m` | Timeout in seconds (default: 30) |
| `--http1.1` | | Force HTTP/1.1 |
| `--http2` | | Use HTTP/2 if the server selects it, otherwise HTTP/1.1. `http://` always uses HTTP/1.1 |
| `--cookie` | `-b` | Cookies to send |
| `--cookie-jar` | `-c` | Cookie jar file path |
| `--help` | `-h` | Show the help text |
| `--version` | `-V` | Show the version |

### `src/cli/output.ts` — Output Formatting

Formats the output of the CLI and the help text. In verbose mode, the request line, `Host` and the headers from the flags go to stderr with the prefix `> `. The request line always says `HTTP/1.1`. The response status and headers go to stdout before the body, without a prefix. `-I` shows no body, and `-o` shows no response headers. A body that is not valid UTF-8 or has a byte below 32 other than tab, LF, form feed, CR and escape is written to stdout unchanged. Any other body that is not empty gets a newline at its end if it has none.
