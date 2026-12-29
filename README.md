# NLcURL

A pure TypeScript HTTP client with native TLS fingerprint impersonation. Zero runtime dependencies.

NLcURL (Next-Level cURL) provides HTTP/1.1 and HTTP/2 request capabilities with a custom stealth TLS engine that reproduces browser-grade TLS and HTTP/2 fingerprints. It is designed for environments where accurate browser impersonation, advanced protocol control, and strict standards compliance are required.

> **Note:** HTTP/3 (QUIC) is not supported. NLcURL supports HTTP/1.1 and HTTP/2 only.

## Documentation

The documentation is in the [`docs/`](docs/) folder of this repository:

| Document | Contents |
|----------|----------|
| [Onboarding Guide](docs/onboarding.md) | From the first request to production integration |
| [API Reference](docs/api.md) | All exports of the `nlcurl` package |
| [Configuration Reference](docs/configuration.md) | Configuration options, defaults, and valid values |
| [Examples](docs/examples.md) | Usage patterns |
| [Module Reference](docs/modules.md) | Architecture and internal modules |
| [Setup Guide](docs/setup.md) | Build, test, and development environment |

## Features

- **TLS Fingerprint Impersonation** — 39 browser profiles of Chrome, Firefox, Safari, Edge, and Tor for the TLS ClientHello (with the stealth engine), HTTP/2 settings, and headers, covering JA3, JA4, and Akamai HTTP/2 fingerprints.
- **Custom Stealth TLS Engine** — A from-scratch TLS 1.2/1.3 implementation with GREASE injection (RFC 8701), cipher suites and extension order from the browser profile, Encrypted Client Hello (ECH) support, HelloRetryRequest handling, KeyUpdate post-handshake rekeying, Extended Master Secret (RFC 7627), and seamless TLS version fallback.
- **HTTP/1.1 & HTTP/2** — HTTP/1.1 with chunked responses, obs-fold header handling, and TE/CL conflict handling. HTTP/2 with HPACK compression, stream multiplexing, flow control, MAX_CONCURRENT_STREAMS enforcement, PUSH_PROMISE rejection, and CONTINUATION size limits.
- **Connection Pooling** — Per-origin connection reuse with idle eviction, limits per origin and in total, and automatic HTTP/2 multiplexing. A request reuses only connections that were opened with the same TLS, proxy, DNS, and profile options.
- **RFC 6265 Cookie Jar** — Persistent cookie storage with Public Suffix List validation, `__Host-`/`__Secure-` prefix enforcement, `SameSite` filtering for a cross-site context that the caller gives (Strict/Lax/None with Secure requirement per RFC 6265bis), `Partitioned` attribute parsing, and Netscape file format import/export.
- **HTTP Caching (RFC 9111)** — In-memory cache with multi-variant `Vary` support, `s-maxage`/`max-age` freshness, `ETag`/`Last-Modified` conditional revalidation, `Age` header, request-side `Cache-Control`, unsafe method invalidation, heuristic freshness, and five cache modes.
- **HSTS (RFC 6797)** — Automatic `http://` to `https://` upgrading with `includeSubDomains` support and configurable preload lists.
- **DNS-over-HTTPS (RFC 8484)** — Wire-format DoH with GET/POST methods, EDNS(0) with padding (RFC 6891/7830), bootstrap resolution, and integrated DNS caching. Sessions use it only for ECH lookups, not for host addresses.
- **HTTPS Resource Records (RFC 9460)** — SVCB/HTTPS DNS record resolution for ALPN hints, ECH config delivery, and address hints. Needs a DNS-over-HTTPS server (`dns.doh`).
- **SSRF Protection** — Optional private/reserved IP and dangerous-port blocking, including redirect validation and DNS-resolved address filtering for connections without a proxy.
- **Proxy Support** — HTTP CONNECT tunneling, HTTPS proxies, SOCKS4a, and SOCKS5 with optional username/password authentication. Environment variable resolution (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`), applied again to each redirect target.
- **WebSocket (RFC 6455)** — WebSocket client with TLS fingerprinting, per-message deflate compression (RFC 7692), control frame validation (≤125 bytes), ping/pong, and binary/text framing. Frame errors that the client detects, invalid UTF-8 text, and corrupt compressed data close the connection with the matching close code.
- **Server-Sent Events** — SSE parser with streaming async generator interface, UTF-8 BOM stripping, and cross-chunk CRLF handling, plus a client that reconnects by itself.
- **Request/Response Interceptors** — Middleware pipeline for modifying requests before send and responses after receipt.
- **Retry with Backoff** — Configurable automatic retry with linear or exponential backoff, jitter, `Retry-After` header respect, and custom retry predicates.
- **Rate Limiting** — Token-bucket rate limiter with configurable request quotas and automatic queuing.
- **Request Body Compression** — Outgoing compression of string and binary bodies with gzip, deflate, and Brotli.
- **Response Decompression** — Automatic decompression of gzip, deflate, Brotli, and zstd (Node.js 22.15+) with multi-layer encoding support. Buffered responses also have ratio checks, and output limits for gzip, deflate, and Brotli.
- **Happy Eyeballs v2 (RFC 8305)** — Dual-stack connection racing with 250ms stagger for optimal latency.
- **Alt-Svc (RFC 7838)** — HTTP Alternative Services tracking. Requests do not use the stored alternatives.
- **FormData (RFC 7578)** — Multipart form-data encoding with file upload support. Native `FormData`, `Blob`, and `File` bodies are also accepted.
- **Authentication** — Built-in Basic, Bearer, and Digest (RFC 7616) authentication, plus helper functions for Digest proxy authentication.
- **Progress Callbacks** — Byte counts at the start and end of an upload and at the end of a download, for HTTP/1.1 requests without `stream`.
- **Structured Logging** — Console and JSON logger implementations with child logger support and configurable log levels.
- **CLI Tool** — `nlcurl` command-line interface with curl-like flags, including joined short flags such as `-sSL`, for scripting and interactive use.
- **Zero Dependencies** — Pure TypeScript with no runtime dependencies. Requires only Node.js ≥ 18.17.0.

## Installation

```bash
npm install nlcurl
```

**Requirements:** Node.js ≥ 18.17.0

## Quick Start

### One-Shot Requests

```typescript
import { get, post } from "nlcurl";

// Simple GET
const response = await get("https://httpbin.org/get");
console.log(response.status);      // 200
console.log(response.json());      // parsed JSON body

// POST with JSON body
const res = await post("https://httpbin.org/post", { key: "value" });
console.log(res.text());
```

### Browser Impersonation

```typescript
import { get } from "nlcurl";

const response = await get("https://example.com", {
  impersonate: "chrome136",
});
```

### Session with Connection Reuse

```typescript
import { createSession } from "nlcurl";

const session = createSession({
  baseURL: "https://api.example.com",
  impersonate: "chrome136",
  headers: { "authorization": "Bearer token" },
  retry: { count: 3, backoff: "exponential" },
});

const users = await session.get("/users");
const user = await session.post("/users", { name: "Alice" });

session.close();
```

### Stealth TLS

```typescript
import { get } from "nlcurl";

// Uses the custom stealth TLS engine (bypasses Node.js TLS)
const response = await get("https://example.com", {
  stealth: true,
  impersonate: "chrome136",
});
```

### WebSocket

```typescript
import { WebSocketClient } from "nlcurl";

const ws = new WebSocketClient("wss://echo.websocket.events", {
  impersonate: "chrome136",
  compress: true,
});

ws.on("open", () => ws.sendText("Hello"));
ws.on("message", (data) => {
  console.log(data);
  ws.close();
});
ws.on("error", (error) => console.error(error.message));
ws.on("close", (code, reason) => console.log("Closed:", code));
```

### CLI

```bash
# Simple GET
nlcurl https://httpbin.org/get

# Impersonate Chrome with verbose output
nlcurl -v --impersonate chrome136 https://example.com

# POST with data
nlcurl -X POST -d '{"key":"value"}' -H "Content-Type: application/json" https://httpbin.org/post

# Through a proxy
nlcurl -x socks5://127.0.0.1:1080 https://example.com

# Silent, but still show errors
nlcurl -sSL -o page.html https://example.com
```

## Browser Profiles

49 resolvable browser profile names across 5 browser families:

| Browser | Profiles |
|---------|----------|
| Chrome | `chrome99` through `chrome136`, `chrome_latest`, `chrome` |
| Firefox | `firefox133` through `firefox138`, `firefox_latest`, `firefox` |
| Safari | `safari153` through `safari182`, `safari_latest`, `safari` |
| Edge | `edge99` through `edge136`, `edge_latest`, `edge` |
| Tor | `tor133` through `tor145`, `tor_latest`, `tor` |

Names ignore letter case, dashes, underscores, and spaces, so `chromeLatest` and `chrome_latest` are the same profile. Not every version in a range has a profile. `nlcurl --list-profiles` prints the names, except the short forms such as `chrome`.

Each profile includes a complete TLS fingerprint (cipher suites, extensions, supported groups, signature algorithms), HTTP/2 settings fingerprint (SETTINGS frame, WINDOW_UPDATE, pseudo-header order), and default HTTP headers with an accurate User-Agent string.

## Standards Compliance

NLcURL implements or references the following RFCs and standards:

| Standard | Coverage |
|----------|----------|
| RFC 8446 | TLS 1.3 — full handshake, key schedule, AEAD record encryption |
| RFC 5246 | TLS 1.2 — ECDHE key exchange, GCM/ChaCha20 cipher suites, ChangeCipherSpec, Finished verification |
| RFC 7627 | Extended Master Secret — improved TLS 1.2 session security |
| RFC 8701 | GREASE — randomized TLS extension values for anti-fingerprinting |
| RFC 8879 | TLS Certificate Compression: Brotli server certificates in stealth TLS 1.3, when the profile offers them |
| RFC 9113 | HTTP/2 — frames, HPACK, flow control, GOAWAY, stream multiplexing |
| RFC 7541 | HPACK — header compression with Huffman encoding |
| RFC 9112 | HTTP/1.1 — message syntax, chunked transfer encoding |
| RFC 9111 | HTTP Caching — freshness, conditional requests, cache modes |
| RFC 9110 | HTTP Semantics — methods, status codes, range requests |
| RFC 6265 | HTTP Cookies — Set-Cookie parsing, domain/path scoping, prefixes |
| RFC 6797 | HSTS — Strict-Transport-Security header processing |
| RFC 8484 | DNS-over-HTTPS — wire-format queries, GET/POST methods |
| RFC 9460 | SVCB/HTTPS DNS Records — service binding, ALPN, ECH delivery |
| RFC 8305 | Happy Eyeballs v2 — dual-stack connection racing |
| RFC 6455 | WebSocket — upgrade handshake, framing, close protocol |
| RFC 7692 | WebSocket Compression — permessage-deflate negotiation |
| RFC 7838 | HTTP Alt-Svc — alternative service advertisement |
| RFC 7578 | Multipart Form Data — multipart/form-data encoding |
| RFC 7616 | HTTP Digest Authentication — MD5, and SHA-256 if the server quotes the name, qop=auth |
| RFC 1928 | SOCKS5 — proxy protocol with auth negotiation |
| RFC 5869 | HKDF — key derivation for TLS key schedule |
| RFC 9180 | HPKE — Hybrid Public Key Encryption for ECH |
| RFC 8297 | 103 Early Hints — Link header parsing |
| RFC 6891 | EDNS(0) — Extension Mechanisms for DNS OPT records |
| RFC 7830 | DNS Padding — query size obfuscation for privacy |
| RFC 6265bis | Cookie SameSite — Strict/Lax/None filtering with a cross-site context, Secure requirement |

## License

MIT
