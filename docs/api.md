# API Reference

Complete API reference for NLcURL v0.18.0. All exports are available from the `"nlcurl"` package entry point.

---

## Top-Level Functions

### `createSession(config?)`

Creates a new persistent session with connection pooling, cookie storage, caching, and middleware support.

```typescript
function createSession(config?: NLcURLSessionConfig): NLcURLSession
```

**Parameters:**
- `config` — Optional session-level configuration. See [NLcURLSessionConfig](#nlcurlsessionconfig).

**Returns:** A new `NLcURLSession` instance.

---

### `request(input)`

Sends a one-shot HTTP request using a temporary session. The session is closed automatically when the response has arrived.

```typescript
function request(input: NLcURLRequest): Promise<NLcURLResponse>
```

When `input.stream` is `true`, the session remains open until the response body stream emits `close`. A response without a stream (`body` is `null`) closes it at once.

Each call has its own session, so connections, cookies and cached responses are not kept for the next call. Pass a `CookieJar` in `cookieJar` to keep the cookies. The `dns` option has no effect here. Use a session for it.

---

### `get(url, options?)`

```typescript
function get(url: string, options?: RequestOptions & { impersonate?: string }): Promise<NLcURLResponse>
```

### `post(url, body?, options?)`

```typescript
function post(url: string, body?: RequestBody, options?: RequestOptions & { impersonate?: string }): Promise<NLcURLResponse>
```

### `put(url, body?, options?)`

```typescript
function put(url: string, body?: RequestBody, options?: RequestOptions & { impersonate?: string }): Promise<NLcURLResponse>
```

### `patch(url, body?, options?)`

```typescript
function patch(url: string, body?: RequestBody, options?: RequestOptions & { impersonate?: string }): Promise<NLcURLResponse>
```

### `del(url, options?)`

```typescript
function del(url: string, options?: RequestOptions & { impersonate?: string }): Promise<NLcURLResponse>
```

### `head(url, options?)`

```typescript
function head(url: string, options?: RequestOptions & { impersonate?: string }): Promise<NLcURLResponse>
```

All convenience functions delegate to `request()` with the appropriate HTTP method set.

### `RequestOptions`

The options of the convenience functions and of the session methods: all fields of [NLcURLRequest](#nlcurlrequest) except `url`, `method` and `body`.

```typescript
type RequestOptions = Omit<NLcURLRequest, "url" | "method" | "body">;
```

---

## NLcURLSession

A persistent HTTP session managing connection pooling, cookie storage, caching, HSTS enforcement, interceptors, rate limiting, and retry logic.

### Constructor

```typescript
new NLcURLSession(config?: NLcURLSessionConfig)
```

Throws `NLcURLError` with code `ERR_VALIDATION` if a value that it checks is invalid. A `dns.doh.server` that is no URL gives a `TypeError` of Node.js. See **Validation** in [Session Options](configuration.md#session-options).

### Methods

#### `session.request(input)`

```typescript
session.request(input: NLcURLRequest): Promise<NLcURLResponse>
```

Sends a request through the full session pipeline: validation → rate limiting → interceptors → second validation → HSTS upgrade and optional SSRF checks → compression → authentication, cookies and XSRF header → caching → retry → protocol negotiation → redirect following → response processing.

A URL with a user name or password, such as `https://user:pass@example.com/`, is refused with `ERR_VALIDATION`. Use the `auth` option.

Throws `NLcURLError` with code `ERR_SESSION_CLOSED` if the session has been closed. Throws `HTTPError` if `throwOnError` is enabled and the response status is outside the 2xx range.

#### `session.get(url, options?)`

```typescript
session.get(url: string, options?: RequestOptions): Promise<NLcURLResponse>
```

#### `session.post(url, body?, options?)`

```typescript
session.post(url: string, body?: RequestBody, options?: RequestOptions): Promise<NLcURLResponse>
```

#### `session.put(url, body?, options?)`

```typescript
session.put(url: string, body?: RequestBody, options?: RequestOptions): Promise<NLcURLResponse>
```

#### `session.patch(url, body?, options?)`

```typescript
session.patch(url: string, body?: RequestBody, options?: RequestOptions): Promise<NLcURLResponse>
```

#### `session.delete(url, options?)`

```typescript
session.delete(url: string, options?: RequestOptions): Promise<NLcURLResponse>
```

#### `session.head(url, options?)`

```typescript
session.head(url: string, options?: RequestOptions): Promise<NLcURLResponse>
```

#### `session.options(url, options?)`

```typescript
session.options(url: string, options?: RequestOptions): Promise<NLcURLResponse>
```

#### `session.query(url, body?, options?)`

Sends an HTTP QUERY request, a safe request that has a body.

```typescript
session.query(url: string, body?: RequestBody, options?: RequestOptions): Promise<NLcURLResponse>
```

#### `session.onRequest(fn)`

Registers a request interceptor. It runs once for each call, before retries and redirects.

```typescript
session.onRequest(fn: RequestInterceptor): this
```

The interceptor sees the absolute URL with its `params`, the headers of the session and the caller, and the options with their session defaults. The defaults for `cache`, `compressBody`, `maxResponseSize` and `referrerPolicy` are applied later, and the `baseURL` of the session is only visible in the URL. It can change the URL, the headers and the options. A change of `params`, `range` or `expect100Continue` has no effect, because these are applied before. HSTS, the SSRF checks, cookies, authentication, the XSRF header and the proxy from the environment are applied after it, for the URL that it returns. So they are not visible in the interceptor. To see the cookies of the jar, call `session.getCookies()?.getCookieHeader(new URL(req.url))`.

The result is validated like the input. An unsafe method, header name or header value fails with `ERR_VALIDATION` before anything is sent.

If the interceptors change the origin of the URL (scheme, host or port), the request loses its `auth` option and its `cookie`, `authorization`, `proxy-authorization`, `x-xsrf-token` and `xsrfHeaderName` headers. This includes values that the interceptor adds for the new origin. The new host gets its own cookies from the jar. To send credentials to another origin, make a separate request to it.

#### `session.onResponse(fn)`

Registers a response interceptor. It runs once for each call.

```typescript
session.onResponse(fn: ResponseInterceptor): this
```

The interceptor sees the final response, also when it comes from the cache, but not the synthetic 504 of `only-if-cached`. It does not see redirects that are followed or responses that are retried. The checks for `integrity`, `maxResponseSize` and `throwOnError` run after it. The fields of a response are read-only. To change one, return a new [NLcURLResponse](#nlcurlresponse).

#### `session.setRateLimit(config)`

Configures a token-bucket rate limiter for the session.

```typescript
session.setRateLimit(config: RateLimitConfig): this
```

`maxRequests` must be a positive integer and `windowMs` a positive number. Other values throw `ERR_VALIDATION`. See [Rate Limiter](#rate-limiter).

#### `session.getCookies()`

```typescript
session.getCookies(): CookieJar | null
```

Returns the session's cookie jar, or `null` if cookies are disabled.

#### `session.getCache()`

```typescript
session.getCache(): CacheStore | null
```

Returns the session's cache, or `null` without `cacheConfig` or with `cacheConfig.enabled: false`.

#### `session.getHSTS()`

```typescript
session.getHSTS(): HSTSStore | null
```

Returns the session's HSTS store, or `null` without `hsts` or with `hsts.enabled: false`.

#### `session.getAltSvc()`

```typescript
session.getAltSvc(): AltSvcStore
```

Returns the alternatives that servers announced in `Alt-Svc` headers. The session stores them, but it does not connect to them. See [Alt-Svc](#alt-svc).

#### `session.close()`

Closes the session and all its connections. Requests whose response has not arrived fail, unless the cache answers them, and so do streamed bodies that have not arrived completely. Requests that wait for a connection and subsequent requests throw `ERR_SESSION_CLOSED`, and nothing more is sent.

```typescript
session.close(): void
```

---

## NLcURLResponse

Encapsulates an HTTP response. The type parameter `T` (default: `unknown`) is the default type of `json()`.

### Constructor

```typescript
new NLcURLResponse<T = unknown>(init: {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  rawHeaders?: Array<[string, string]>;  // Default: the entries of `headers`
  rawBody: Buffer;
  body?: Readable | null;                // Default: null
  httpVersion: string;
  url: string;
  redirectCount: number;
  timings: RequestTimings;
  request: ResponseMeta;
})
```

The library creates the responses. A response interceptor can use the constructor to return a changed one.

### Properties

| Property | Type | Description |
|----------|------|-------------|
| `status` | `number` | HTTP status code |
| `statusText` | `string` | HTTP reason phrase. Empty over HTTP/2 |
| `headers` | `Record<string, string>` | Response headers (lowercase keys). Repeated headers are joined with `, `, and `set-cookie` with `; `. Use `getAll()` for the single values |
| `rawHeaders` | `Array<[string, string]>` | Raw header pairs preserving original casing and duplicates, also for a response from the cache. There, the cache replaces `age` |
| `rawBody` | `Buffer` | Full response body as a Buffer, after decompression. An encoding that Node.js cannot decompress is left in place. Empty for streaming responses |
| `body` | `Readable \| null` | Readable stream for streaming responses, also when they come from the cache. `null` for buffered ones and for the 504 of `only-if-cached` |
| `httpVersion` | `string` | Negotiated HTTP version: `"h2"` for HTTP/2, otherwise the version that the server sent (e.g. `"HTTP/1.1"`). The 504 of `only-if-cached` has `"HTTP/1.1"` |
| `url` | `string` | Final URL after redirects |
| `redirectCount` | `number` | Number of redirects followed |
| `timings` | `RequestTimings` | Per-phase timing measurements in milliseconds |
| `request` | `ResponseMeta` | Metadata about the originating request |

### Accessors

| Accessor | Type | Description |
|----------|------|-------------|
| `ok` | `boolean` | `true` if status is 200–299 |
| `contentLength` | `number` | Content-Length header value, or raw body length |
| `contentType` | `string` | Content-Type header value, or empty string |
| `etag` | `string \| undefined` | ETag header value |
| `lastModified` | `string \| undefined` | Last-Modified header value |
| `cacheControl` | `string \| undefined` | Cache-Control header value |
| `contentRange` | `string \| undefined` | Content-Range header value |
| `acceptRanges` | `string \| undefined` | Accept-Ranges header value |

### Methods

#### `response.text()`

Decodes the raw body as UTF-8 text. Throws if the response is streaming.

```typescript
response.text(): string
```

#### `response.json<R>()`

Parses the response body as JSON. Throws if the response is streaming. Caches the parsed result.

```typescript
response.json<R = T>(): R
```

#### `response.getAll(name)`

Returns all header values for the given header name from the raw headers array.

```typescript
response.getAll(name: string): string[]
```

---

## Request Types

### `NLcURLRequest`

Full request descriptor.

```typescript
interface NLcURLRequest {
  url: string;
  method?: HttpMethod;                    // Default: "GET"
  headers?: Record<string, string>;
  body?: RequestBody;
  timeout?: number | TimeoutConfig;
  signal?: AbortSignal;

  // Fingerprinting
  impersonate?: string;                   // Browser profile name
  ja3?: string;                           // Not applied. Use impersonate
  akamai?: string;                        // Not applied. Use impersonate
  stealth?: boolean;                      // Use custom stealth TLS engine

  // Redirects
  followRedirects?: boolean;              // Default: true
  maxRedirects?: number;                  // Default: 20

  // TLS
  insecure?: boolean;                     // Skip certificate verification
  tls?: TLSOptions;                       // Client certs, CA, pins, revocation lists

  // Proxy
  proxy?: string;                         // Proxy URL (http/https/socks4/socks5)
  proxyAuth?: [string, string];           // [username, password]

  // Protocol
  httpVersion?: "1.1" | "2";

  // URL
  baseURL?: string;
  params?: Record<string, string | number | boolean>;

  // Cookies
  cookieJar?: boolean | string | CookieJar;  // One-shot functions only. A session uses its own jar

  // Headers
  acceptEncoding?: string;                // No effect. Set the accept-encoding header
  headerOrder?: string[];                 // Not applied

  // DNS
  dnsFamily?: 4 | 6;
  dns?: DNSConfig;                        // Not applied here. Set it on the session
  ech?: ECHOptions;                       // Needs stealth TLS

  // Streaming
  stream?: boolean;

  // Auth
  auth?: AuthConfig;

  // Caching
  cache?: CacheMode;

  // Range
  range?: string;

  // Callbacks. Only for HTTP/1.1 without `stream`
  onUploadProgress?: ProgressCallback;
  onDownloadProgress?: ProgressCallback;
  onEarlyHints?: EarlyHintsCallback;

  // Behavior
  throwOnError?: boolean;
  expect100Continue?: boolean;            // Only adds the header. The body is not held back
  compressBody?: RequestEncoding;
  methodOverride?: "QUERY";               // Send as POST with X-HTTP-Method-Override: QUERY

  // Security & Standards
  blockPrivateIPs?: boolean;              // Block private/reserved literal IPs and, without a proxy, DNS-resolved addresses
  blockDangerousPorts?: boolean;          // Block dangerous ports, such as 22, 25 and 6000
  referrerPolicy?: ReferrerPolicy;        // W3C Referrer-Policy for redirects
  integrity?: string;                     // SRI hash. Not checked for streams, empty bodies and direct cache hits
  maxResponseSize?: number;               // Maximum response body in bytes. Checked after the download, not for streams

  // Logging
  logger?: Logger;                        // One-shot functions only. A session uses its own logger
}
```

See [Request Options](configuration.md#request-options) for the details of each option.

### `HttpMethod`

```typescript
type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" | "QUERY";
```

### `RequestBody`

```typescript
type RequestBody = string | Buffer | ArrayBuffer | ArrayBufferView | URLSearchParams | Record<string, unknown> | ReadableStream<Uint8Array> | FormData | globalThis.FormData | Blob | null;
```

Body type detection:
- `Record<string, unknown>` → serialized as JSON with `application/json` content type.
- `URLSearchParams` → serialized with `application/x-www-form-urlencoded` content type.
- `FormData` (the class of this library) → serialized as multipart with the form's boundary in the content type.
- `globalThis.FormData` (the native class of Node.js) → read into a Buffer once and sent as multipart with its boundary in the content type.
- `Blob` and `File` → read into a Buffer once and sent as raw bytes with the type of the `Blob`. Without a type, no content type is sent.
- `string` → sent as-is with `text/plain; charset=utf-8` content type. A string that `compressBody` compresses gets no content type, so set one.
- `Buffer`, `ArrayBuffer`, typed arrays and `DataView` → sent as raw bytes without a content type.
- `ReadableStream<Uint8Array>` → read into a Buffer once, so that a redirect or a retry can send it again.

HTTP/1.1 and HTTP/2 use the same defaults. A content type set by the caller is kept. `Map`, `Set`, numbers and booleans are refused with `ERR_VALIDATION`. Do not pass a `FormData` object from another library. It is refused or sent as JSON.

### `TimeoutConfig`

Per-phase timeout thresholds in milliseconds. See [Timeout Options](configuration.md#timeout-options), and [TimeoutError](#timeouterror) for the errors.

```typescript
interface TimeoutConfig {
  connect?: number;
  tls?: number;
  response?: number;
  total?: number;
}
```

### `RequestTimings`

```typescript
interface RequestTimings {
  dns: number;        // DNS lookup
  connect: number;    // Whole connection setup: DNS, TCP, proxy and TLS
  tls: number;        // Always 0. The handshake is part of connect
  firstByte: number;  // Until the headers
  total: number;      // With retries and redirects, without rate limiting and interceptors. With `stream`, until the headers
}
```

All values are in milliseconds. `dns` and `connect` are 0 when the request reuses a connection.

### `ProgressEvent`

```typescript
interface ProgressEvent {
  bytes: number;
  totalBytes: number;
  percent: number;    // 0 to 100
}

type ProgressCallback = (event: ProgressEvent) => void;
```

The callbacks run only for HTTP/1.1 requests without `stream`. `onUploadProgress` is called at the start and at the end of the upload, and its byte counts include the request headers. `onDownloadProgress` is called once, when the body is complete. Each redirect, retry and second request of a Digest login calls them again.

### `RetryConfig`

```typescript
interface RetryConfig {
  count: number;              // Max retry attempts. Without it, the retry options have no effect
  delay: number;              // Base delay in ms (default: 1000)
  backoff: "linear" | "exponential";  // Default: "exponential"
  jitter: number;             // Max jitter in ms (default: 200)
  retryOn?: (error: Error | null, statusCode?: number) => boolean;
}
```

Exponential backoff uses `2^(attempt-1)` as the factor, capped at 32×. Linear backoff uses the attempt number as the factor. If the response has a `Retry-After` header, the session waits for that time, capped at 5 minutes, and then for the backoff.

Default retryable conditions: `ConnectionError`, `TimeoutError`, `TLSError`, specific HTTP/2 error codes (PROTOCOL_ERROR, INTERNAL_ERROR, REFUSED_STREAM, CANCEL, ENHANCE_YOUR_CALM, HTTP_1_1_REQUIRED), and status codes 429, 500, 502, 503, 504. An `AbortError` and an error with the code `ERR_VALIDATION` are never retried, also with a custom `retryOn`.

`retryOn` replaces the default conditions. A refused connection, a failed DNS lookup and a connect timeout are plain Node.js errors, and a connection that ends too early is an `HTTPError` with `statusCode` 0. The default conditions do not retry them. Use `retryOn` for these errors.

### `NLcURLSessionConfig`

```typescript
interface NLcURLSessionConfig {
  baseURL?: string;
  headers?: Record<string, string>;
  timeout?: number | TimeoutConfig;
  impersonate?: string;
  ja3?: string;                           // Not applied. Use impersonate
  akamai?: string;                        // Not applied. Use impersonate
  stealth?: boolean;
  proxy?: string;
  proxyAuth?: [string, string];
  followRedirects?: boolean;
  maxRedirects?: number;
  insecure?: boolean;
  httpVersion?: "1.1" | "2";
  cookieJar?: boolean | string | CookieJar;  // A string creates an empty jar, as `true` does. No file is read
  retry?: Partial<RetryConfig>;
  acceptEncoding?: string;                // No effect. Set the accept-encoding header
  dnsFamily?: 4 | 6;
  logger?: Logger;
  tls?: TLSOptions;
  throwOnError?: boolean;
  onUploadProgress?: ProgressCallback;    // No effect here. Set it on the request
  onDownloadProgress?: ProgressCallback;  // No effect here. Set it on the request
  cacheConfig?: CacheConfig;
  hsts?: HSTSConfig;
  dns?: DNSConfig;
  ech?: ECHOptions;
  altSvc?: boolean;                       // Store Alt-Svc headers. Default: true
  auth?: AuthConfig;
  compressBody?: RequestEncoding;
  blockPrivateIPs?: boolean;
  blockDangerousPorts?: boolean;
  referrerPolicy?: ReferrerPolicy;
  maxResponseSize?: number;
  xsrfCookieName?: string;
  xsrfHeaderName?: string;                // Default: "X-XSRF-TOKEN"
}
```

See [Session Options](configuration.md#session-options) for the details of each option.

### `AuthConfig`

```typescript
interface AuthConfig {
  type: "basic" | "bearer" | "digest" | "aws-sigv4" | "negotiate" | "ntlm";
  username?: string;        // Required for "basic" and "digest"
  password?: string;        // Optional for "basic" and "digest"
  token?: string;           // Required for "bearer", "negotiate", and "ntlm"
  awsRegion?: string;       // Required for "aws-sigv4"
  awsService?: string;      // Required for "aws-sigv4"
  awsAccessKeyId?: string;  // Required for "aws-sigv4"
  awsSecretKey?: string;    // Required for "aws-sigv4"
  awsSessionToken?: string; // Optional for "aws-sigv4"
}
```

**Digest authentication:** When `auth.type` is `"digest"`, the session sends the first request without a login of its own and answers a 401 response once. An `authorization` header of the caller goes out with the first request and is replaced in the second. The Digest challenge must come first in `WWW-Authenticate`. Another challenge after it can overwrite its values. The algorithm can be MD5, SHA-256 or SHA-512-256, also with `-sess`. A name with a hyphen works only if the server puts it in quotes. The session answers with `qop=auth`, or without `qop` if the challenge has none, so a server that accepts only `auth-int` refuses the login.

**AWS SigV4:** The session adds only the `authorization` header. It does not send the headers `x-amz-date` and, with `awsSessionToken`, `x-amz-security-token` that it signs, and it signs an empty body. AWS needs these headers to check a signature, so sign requests to AWS with an AWS library and pass the headers in `headers`.

**Negotiate/NTLM authentication:** Set `auth.type` to `"negotiate"` or `"ntlm"` and provide a base64-encoded `token` for Kerberos/NTLM authentication. The session sends the token. It does not answer a challenge. For a login of several steps, send one request for each step, with the next token.

These logins can belong to the connection, not to the request. The server can then treat a later request on the same connection as logged in, also if it has other credentials or none. Follow these rules:

- Use a separate session for each identity, and close it after use.
- Send the steps one after the other over HTTP/1.1 (`httpVersion: "1.1"`), and send no other requests in the session at the same time.
- If the connection closes, start the login again. The session cannot promise that all steps use one connection.

**Proxy credentials:** Use `proxyAuth`. It is the only source of credentials for the CONNECT or SOCKS handshake. A `proxy-authorization` header is a normal request header, so the target server receives it.

### `CoreDigestChallenge`

Parsed Digest challenge from a `WWW-Authenticate` header (RFC 7616). The export `DigestChallenge` is the type for [proxy challenges](#proxy-authentication), which also has a `domain` field.

```typescript
interface CoreDigestChallenge {
  realm: string;
  nonce: string;
  qop?: string;
  opaque?: string;
  algorithm?: string;
  stale?: boolean;
}
```

### `buildAuthHeader(auth, context?)`

Returns the value of an `Authorization` header, or `undefined` when a field that the scheme needs is missing. The optional `context` parameter is for stateful schemes:

```typescript
function buildAuthHeader(
  auth: AuthConfig,
  context?: {
    method?: string;          // HTTP method (Digest/SigV4)
    url?: string;             // Request URL (Digest/SigV4)
    wwwAuthenticate?: string; // WWW-Authenticate header (Digest)
    headers?: Record<string, string>;  // Request headers (SigV4)
    body?: Buffer;            // Request body (SigV4, Digest with auth-int)
  },
): string | undefined;
```

If the challenge offers `auth-int` and `context.body` is set, the Digest response covers the body. Without a body, the function answers with `qop=auth`. If the challenge has no `qop`, the response has none either.

### `parseAuthenticateScheme(header)`

Returns the scheme name of a `WWW-Authenticate` or `Proxy-Authenticate` header in lower case, such as `"digest"`. Returns `undefined` for a scheme without parameters, such as `NTLM` alone, and for a scheme name with a hyphen.

```typescript
function parseAuthenticateScheme(header: string): string | undefined
```

### `ResponseMeta`

```typescript
interface ResponseMeta {
  url: string;
  method: HttpMethod;
  headers: Record<string, string>;  // Without the headers of a browser profile
  command?: string;                 // Never set
  tlsVersion?: string;              // HTTPS only, e.g. "TLSv1.3"
  tlsCipher?: string;               // HTTPS only
  alpnProtocol?: string;            // HTTPS only, e.g. "h2"
}
```

### `ServerSentEvent`

An event from [parseSSEStream](#parsessestreamstream), [SSEParser](#sseparser) or [SSEClient](#sseclient).

```typescript
interface ServerSentEvent {
  event: string;    // "message" if the server sent no event field
  data: string;     // Several data lines are joined with a line break
  id: string;       // Last id that the server sent, or an empty string
  retry?: number;   // Retry delay in milliseconds
}
```

---

## Error Classes

All error classes of the library extend `NLcURLError`, which extends `Error` and includes a machine-readable `code` property. They support `toJSON()` serialization, which also includes `stack` and, if set, `cause` and the extra property of the classes below.

Some failures are not an `NLcURLError`:

- Without a proxy, a refused connection and a failed DNS lookup reject with the error of Node.js, for example with the code `ECONNREFUSED` or `ENOTFOUND`. When the TCP connection takes too long, the code is `ETIMEDOUT`.
- A malformed HTTP/1.1 response and corrupt compressed data reject with a plain `Error`. With `stream: true`, corrupt data fails the stream instead.
- `text()` and `json()` throw an `Error` for a streaming response, and `json()` throws a `SyntaxError` for invalid JSON.

### `NLcURLError`

```typescript
class NLcURLError extends Error {
  readonly code: string;
  constructor(message: string, code: string, cause?: Error);
  toJSON(): Record<string, unknown>;
}
```

### `TLSError`

TLS-level errors with optional alert code.

```typescript
class TLSError extends NLcURLError {
  readonly alertCode?: number;
  constructor(message: string, alertCode?: number, cause?: Error);
}
```

Code: `ERR_TLS`

With the standard engine, `alertCode` is set only for alert 120: the server supports none of the offered ALPN protocols. The number of another alert is only in the message.

In stealth mode, `alertCode` is the alert that the server sent, or the alert that describes the problem that the client found. Other failures, such as a timeout or a pin mismatch, have no `alertCode`.

| Alert | Problem found by the client |
|-------|-----------------------------|
| 10 | Unexpected message, a second HelloRetryRequest, or an invalid ChangeCipherSpec |
| 42 | Certificate for another host, with an invalid signature, from an issuer that is not a CA, or outside the path length or name constraints of its CA |
| 45, 48 | Expired certificate, or no path to a trusted root |
| 47 | Selection that the client did not offer, a downgrade to an older TLS version, or an invalid key |
| 50, 51 | Malformed message, or a signature or Finished that does not verify |
| 70 | TLS version that the client does not support |
| 109, 110 | Missing extension, or an extension that the client did not ask for |
| 121 | Server did not accept Encrypted Client Hello |

### `HTTPError`

HTTP-level errors with status code.

```typescript
class HTTPError extends NLcURLError {
  readonly statusCode: number;
  constructor(message: string, statusCode: number, cause?: Error);
}
```

Code: `ERR_HTTP`

### `TimeoutError`

Timeout during a specific request phase.

```typescript
class TimeoutError extends NLcURLError {
  readonly phase: "connect" | "tls" | "response" | "total";
  constructor(message: string, phase: "connect" | "tls" | "response" | "total", cause?: Error);
}
```

Code: `ERR_TIMEOUT`

The library uses two phases. `"response"` means that the response took too long, whichever timeout option set the limit. `"total"` means that no connection became free in time. The other limits give other errors: `ETIMEDOUT` from Node.js for the TCP connection, `TLSError` for the TLS handshake and `ProxyError` for a proxy.

### `ProxyError`

Proxy connection or tunneling failure.

```typescript
class ProxyError extends NLcURLError {
  constructor(message: string, cause?: Error);
}
```

Code: `ERR_PROXY`

### `AbortError`

Request cancelled via `AbortSignal`.

```typescript
class AbortError extends NLcURLError {
  constructor(message?: string, cause?: Error);  // Default message: "Request aborted"
}
```

Code: `ERR_ABORTED`

### `ConnectionError`

The TCP connection of a `ws://` WebSocket took longer than `timeout`. HTTP requests do not use this class. They reject with the error of Node.js.

```typescript
class ConnectionError extends NLcURLError {
  constructor(message: string, cause?: Error);
}
```

Code: `ERR_CONNECTION`

### `ProtocolError`

HTTP protocol violation with optional HTTP/2 error code.

```typescript
class ProtocolError extends NLcURLError {
  readonly errorCode?: number;
  constructor(message: string, errorCode?: number, cause?: Error);
}
```

Code: `ERR_PROTOCOL`

### Error Code Reference

| Code | Class | Description |
|------|-------|-------------|
| `ERR_TLS` | `TLSError` | TLS handshake or record-layer failure |
| `ERR_HTTP` | `HTTPError` | Non-2xx status when `throwOnError` is enabled, or the connection ended before the response was complete (`statusCode` is 0) |
| `ERR_TIMEOUT` | `TimeoutError` | The response took too long, or no connection became free in time |
| `ERR_PROXY` | `ProxyError` | Proxy connection failure |
| `ERR_ABORTED` | `AbortError` | Request cancelled via AbortSignal |
| `ERR_CONNECTION` | `ConnectionError` | The TCP connection of a `ws://` WebSocket took longer than `timeout` |
| `ERR_PROTOCOL` | `ProtocolError` | HTTP/2 protocol violation, a stream or connection that the server ended, or HTTP/1.1 was requested and the server only offers HTTP/2 |
| `ERR_VALIDATION` | `NLcURLError` | Invalid request or configuration parameter, an unsupported body type, a URL that a safety option blocks, or an option that the TLS engine cannot apply |
| `ERR_MAX_REDIRECTS` | `NLcURLError` | More redirects than `maxRedirects`, including a redirect loop |
| `ERR_INVALID_REDIRECT` | `NLcURLError` | Redirect to an invalid URL, or to a protocol other than HTTP and HTTPS |
| `ERR_AMBIGUOUS_REDIRECT` | `NLcURLError` | Redirect with several different `Location` headers |
| `ERR_INTEGRITY_MISMATCH` | `NLcURLError` | The body does not match `integrity` |
| `ERR_BODY_TOO_LARGE` | `NLcURLError` | The body is larger than `maxResponseSize` |
| `ERR_BLOCKED_ADDRESS` | `NLcURLError` | Connection blocked by resolved-address SSRF protection |
| `ERR_SESSION_CLOSED` | `NLcURLError` | Request on a closed session |
| `ERR_UNKNOWN_PROFILE` | `NLcURLError` | Unrecognized browser profile name |
| `ERR_UNKNOWN` | `NLcURLError` | A request failed with a value that is not an `Error`, for example from a `ReadableStream` body |
| `ERR_WS_UPGRADE` | `NLcURLError` | The server refused the WebSocket upgrade or answered it incorrectly |
| `ERR_WS_TIMEOUT` | `NLcURLError` | The WebSocket upgrade took longer than `timeout` |
| `ERR_WS_NOT_OPEN` | `NLcURLError` | Data was sent on a WebSocket that is not open |
| `ERR_WS_INVALID_CLOSE_CODE` | `NLcURLError` | `close()` was called on an open connection with a code other than 1000 and 3000–4999 |
| `ERR_WS_PROTOCOL` | `NLcURLError` | Invalid data from a WebSocket server |

---

## Browser Fingerprints

### `getProfile(name)`

Resolves a browser profile by name. Names are normalized (lowercased, dashes, underscores and spaces stripped). Supports exact names (`"chrome136"`) and generic aliases (`"chrome"`, `"chromeLatest"`, `"chrome_latest"`).

```typescript
function getProfile(name: string): BrowserProfile | undefined
```

### `listProfiles()`

Returns all registered profile name strings, sorted. The list includes the `_latest` aliases, but not the short names such as `"chrome"`.

```typescript
function listProfiles(): string[]
```

### `DEFAULT_PROFILE`

The browser profile that the stealth engine uses without `impersonate` (`chrome_latest`). Its `name` is that of the current version, such as `"chrome136"`.

```typescript
const DEFAULT_PROFILE: BrowserProfile
```

### `BrowserProfile`

```typescript
interface BrowserProfile {
  name: string;
  browser: "chrome" | "firefox" | "safari" | "edge" | "tor";
  version: string;
  tls: TLSProfile;
  h2: H2Profile;
  headers: HeaderProfile;
}
```

### `TLSProfile`

Defines the complete TLS ClientHello structure for fingerprint impersonation.

```typescript
interface TLSProfile {
  recordVersion: number;
  clientVersion: number;
  cipherSuites: number[];
  compressionMethods: number[];
  extensions: TLSExtensionDef[];
  supportedGroups: number[];
  signatureAlgorithms: number[];
  alpnProtocols: string[];
  grease: boolean;
  randomSessionId: boolean;
  certCompressAlgorithms?: number[];
  keyShareGroups: number[];
  pskKeyExchangeModes?: number[];
  supportedVersions: number[];
  ecPointFormats?: number[];
  tokenBindingParams?: Buffer;
  delegatedCredentials?: number[];
  recordSizeLimit?: number;
  applicationSettings?: string[];
}

// Not exported
interface TLSExtensionDef {
  type: number;
  data?: (sni: string) => Buffer;
}
```

### `H2Profile`

Defines the HTTP/2 fingerprint structure (Akamai fingerprint components).

```typescript
interface H2Profile {
  settings: Array<{ id: number; value: number }>;
  windowUpdate: number;
  pseudoHeaderOrder: string[];
  priorityFrames?: Array<{ streamId: number; exclusive: boolean; dependsOn: number; weight: number }>;
  headerOrder?: string[];
}
```

### `HeaderProfile`

```typescript
interface HeaderProfile {
  headers: Array<[string, string]>;
  userAgent: string;
}
```

### Fingerprint Functions

#### `ja3Hash(profile)`

Computes the JA3 hash (MD5) of a TLS profile.

```typescript
function ja3Hash(profile: TLSProfile): string
```

#### `ja3String(profile)`

Returns the raw JA3 string (comma-separated fields: TLS version, cipher suites, extensions, groups, ec point formats). GREASE values are filtered out.

```typescript
function ja3String(profile: TLSProfile): string
```

#### `ja4Fingerprint(profile, hasSNI?)`

Computes a JA4-style fingerprint string for a TLS profile. GREASE values of the versions, cipher suites and extensions are filtered out before hashing. The result differs from the JA4 specification in two parts, so do not compare it with the values of other tools: it has an underscore before the ALPN part, and its last hash includes the SNI and ALPN extensions.

```typescript
function ja4Fingerprint(profile: TLSProfile, hasSNI?: boolean): string
```

#### `ja4aSection(profile, hasSNI?)`

Computes only the first section, containing transport, TLS version, SNI mode, cipher/extension counts, and ALPN, such as `t13d1518_h2`. `hasSNI` defaults to `true` in both functions.

```typescript
function ja4aSection(profile: TLSProfile, hasSNI?: boolean): string
```

#### `akamaiFingerprint(profile)`

Computes an HTTP/2 fingerprint from the Akamai components (settings, window update, priority frames, pseudo-header order). It writes the full pseudo-header names, and an empty field without priority frames. Other tools write `m,a,s,p` and `0` there.

```typescript
function akamaiFingerprint(profile: H2Profile): string
```

---

## TLS

### `TLSOptions`

Client certificate and pinning options.

```typescript
interface TLSOptions {
  cert?: string | Buffer;
  key?: string | Buffer;
  passphrase?: string;
  pfx?: string | Buffer;
  ca?: string | Buffer | Array<string | Buffer>;
  pinnedPublicKey?: string | string[];
  crl?: string | Buffer | Array<string | Buffer>;  // Certificate revocation lists. Refused with stealth.
}
```

With `stealth: true`, an `https://` request with `crl` fails with an `NLcURLError` (`ERR_VALIDATION`) before it connects, because the stealth engine cannot check revocation lists. The stealth engine also ignores `cert`, `key`, `passphrase`, `pfx` and `ca`: it sends no client certificate and trusts only the bundled root certificates of Node.js. See [TLS Options](configuration.md#tls-options).

The `pinnedPublicKey` field accepts SHA-256 SPKI pin(s) in the format `sha256//<base64>` per RFC 7469. A `TLSError` is thrown on mismatch.

### `TLSSessionCache`

LRU cache for TLS session tickets enabling session resumption.

```typescript
class TLSSessionCache {
  constructor(options?: SessionCacheOptions);
  set(origin: string, ticket: Buffer, lifetimeMs?: number, alpn?: string, peerCertificate?: Buffer): void;
  get(origin: string): SessionTicketEntry | undefined;
  delete(origin: string): boolean;
  clear(): void;
  get size(): number;
}

interface SessionCacheOptions {
  maxEntries?: number;         // Default: 256
  defaultLifetimeMs?: number;  // Default: 7200000 (2 hours)
}

interface SessionTicketEntry {
  ticket: Buffer;
  expiresAt: number;           // Timestamp in milliseconds
  alpn?: string;
  peerCertificate?: Buffer;    // Leaf certificate of the server in DER format
}
```

Each session has its own cache. You cannot pass one to a session. The standard engine offers a ticket only to the same server with the same TLS options (also the client certificate), proxy and profile. On a resumed connection it checks the pins again and, unless `insecure` is set, the host name. The stealth engine stores the TLS 1.3 tickets that it receives, but it does not resume sessions. The stealth engine supports both TLS 1.3 and TLS 1.2, with automatic protocol fallback and Extended Master Secret negotiation (RFC 7627).

### `ECHOptions`

```typescript
interface ECHOptions {
  enabled?: boolean;                  // true needs stealth TLS. With false, ECH is not used and the other options are ignored
  echConfigList?: string | Buffer;    // ECHConfigList, or its base64 form. Needs stealth TLS
  grease?: boolean;                   // Not supported. true is refused
  maxRetries?: number;                // Not applied
}
```

`grease: true`, and `echConfigList` or `enabled: true` without stealth TLS, fail an `https://` request with an `NLcURLError` (`ERR_VALIDATION`) before it connects. A malformed list fails with a `TLSError` after the TCP connection. If no entry of the list is supported, the connection continues without ECH. See [ECH Options](configuration.md#ech-options).

### ECH Functions

```typescript
function parseECHConfigList(data: Buffer): ECHParameters | null;
function generateGreaseECH(): Buffer;
function parseECHRetryConfigs(data: Buffer): ECHParameters | null;
function shouldRetryECH(retryCount: number, maxRetries: number, retryConfigs: ECHParameters | null): boolean;

interface ECHParameters {
  echConfigList: Buffer;  // The parsed data
  outerSNI: string;       // Public name of the first entry
  configs: ECHConfig[];
}

interface ECHConfig {
  version: number;
  length: number;         // Length of `contents`
  contents: Buffer;
  publicName: string;
}
```

These are helpers for your own code. The parsers split a list into its entries, but do not validate them. They return `null` if the list is cut off or has no complete entry. `generateGreaseECH()` returns random data for a GREASE ECH extension. `shouldRetryECH()` returns `true` while `retryCount` is below `maxRetries` and `retryConfigs` has an entry. The stealth engine does not use the retry configurations of a server that rejects ECH.

### Keylog

```typescript
function setKeylogFile(path: string | undefined): void;
function getKeylogFile(): string | undefined;
```

Outputs NSS Key Log format (compatible with Wireshark) to the specified file or the `SSLKEYLOGFILE` environment variable. `setKeylogFile(undefined)` turns it off. Only connections of the standard engine are logged, not those with `stealth: true`.

### `SAFE_DEFAULT_CIPHERS`

IANA numbers of the TLS 1.3 cipher suites and of the TLS 1.2 suites with ECDHE and AES-GCM or ChaCha20-Poly1305. It is a list for your own code. The library does not use it.

```typescript
const SAFE_DEFAULT_CIPHERS: readonly number[]
```

---

## Cookies

### `CookieJar`

Cookie storage based on RFC 6265 with Public Suffix List validation.

```typescript
class CookieJar {
  constructor(options?: { maxCookies?: number; maxCookiesPerDomain?: number });
  setCookies(headers: Record<string, string>, requestUrl: URL, rawHeaders?: Array<[string, string]>): void;
  getCookieHeader(url: URL, context?: {
    siteOrigin?: URL;
    isSameSite?: boolean;
    type?: "navigate" | "subresource";
    method?: string;
  }): string;
  clear(): void;
  clearDomain(domain: string): void;
  all(options?: { includeHttpOnly?: boolean }): ReadonlyArray<Cookie>;
  get size(): number;
  toNetscapeString(): string;
  loadNetscapeString(content: string): void;
}

// Not exported
interface Cookie {
  name: string;
  value: string;
  domain: string;
  hostOnly: boolean;
  path: string;
  expires?: Date;
  maxAge?: number;       // Seconds
  secure: boolean;
  httpOnly: boolean;
  sameSite?: "strict" | "lax" | "none";
  partitioned?: boolean;
  createdAt: number;
  lastAccessedAt: number;
}
```

Defaults: max 3000 cookies total, 180 per domain. Both prefixes `__Host-` and `__Secure-` require the `Secure` attribute. `__Host-` also requires a cookie without `Domain` and with the effective path `/`. `SameSite` defaults to `"lax"`. LRU eviction targets the domain with the most cookies first. The jar reads up to 50 `Set-Cookie` headers of a response. With a request, it sends at most 150 cookies. If they have more than 8190 bytes, cookies are left out, but not the first one.

A `Partitioned` cookie must be `Secure`. `getCookieHeader()` leaves it out with `isSameSite: false`. A session never sets that context, so it sends the cookie. The jar has no separate storage for each top-level site.

**`all()` security:** By default, `all()` excludes `httpOnly` cookies to prevent accidental exposure to client-side code. Pass `{ includeHttpOnly: true }` to include them.

**`loadNetscapeString()` validation:** Validates `__Host-` and `__Secure-` prefix constraints, caps expiry to 400 days, skips expired cookies, and rejects domains without a dot (except localhost and IPv6 addresses). Flags are read in any letter case, and every value other than `TRUE` means `FALSE`, as in curl. So a row with an unknown subdomain flag is kept as a host-only cookie. A `__Host-` cookie is always host-only. The `#HttpOnly_` rows that curl writes are loaded as HttpOnly cookies.

**`toNetscapeString()` format:** Each row has an eighth column with the HttpOnly flag. `loadNetscapeString()` reads it, but curl skips rows with eight columns. There is no column for `SameSite` and `Partitioned`, so a file does not keep them.

**Cookie scope:** A cookie that was set without `Domain` has `hostOnly: true` and is sent only to that exact host. In a Netscape file it is a row with the bare host and the subdomain flag `FALSE`. A cookie with `Domain` is a row with a leading dot and `TRUE`. `loadNetscapeString()` uses only the flag, so a row with `FALSE` and a leading dot is also host-only.

**Files from older versions:** NLcURL 0.16 and earlier wrote every cookie with a leading dot and `TRUE`. The original scope of these rows is lost, so they load as domain cookies and are sent to subdomains. A `__Host-` cookie never applies to subdomains, so its row loads as host-only and keeps its scope. If subdomains are not trusted, delete such a file and get the cookies from their servers again.

The optional `context` parameter on `getCookieHeader()` enables SameSite enforcement. Set `isSameSite: false` for a cross-site request. The default is `true`, and `siteOrigin` alone has no effect. `Strict` cookies are then excluded, and `Lax` cookies are sent only with `type: "navigate"` and the method GET (the default) or HEAD. A session does not set a `context`. The parser rejects `SameSite=None` cookies that lack the `Secure` attribute (RFC 6265bis §4.1.2.7).

### Public Suffix Functions

```typescript
function isPublicSuffix(domain: string): boolean;
function getRegistrableDomain(hostname: string): string | null;
```

`getRegistrableDomain()` returns the public suffix with one more label, such as `example.co.uk`. It returns `null` for a recognized public suffix and for a name without a dot. Do not pass IP addresses.

Uses a lazily-built trie against the Mozilla Public Suffix List, supporting exact rules, wildcard rules, and exception rules.

---

## Cache

### `CacheStore`

In-memory HTTP cache based on RFC 9111.

```typescript
class CacheStore {
  constructor(config?: CacheConfig);
  static cacheKey(method: string, url: string): string;
  lookup(req: NLcURLRequest): {
    entry?: CacheEntry;
    fresh: boolean;
    staleWhileRevalidate: boolean;
  };
  evaluate(req: NLcURLRequest, modeOverride?: CacheMode): {
    conditionalHeaders?: Record<string, string>;  // Headers to revalidate `matchedEntry`
    shouldStore: boolean;
    matchedEntry?: CacheEntry;
    serveCached?: CacheEntry;                      // Entry to use without a request
  };
  store(req: NLcURLRequest, response: NLcURLResponse): void;
  invalidateIfUnsafe(method: string, url: string, status: number): void;
  mergeNotModified(entry: CacheEntry, response304: NLcURLResponse): NLcURLResponse;
  responseFromEntry(entry: CacheEntry, req: NLcURLRequest): NLcURLResponse;
  delete(method: string, url: string): boolean;
  clear(): void;
  get size(): number;
  get totalSize(): number;
}
```

Defaults: max 1000 entries, 50 MiB total size. Cacheable methods: GET, HEAD. Cacheable status codes: 200, 203, 204, 300, 301, 308, 404, 405, 410, 414, 501. Other codes are stored only with `max-age` or `s-maxage`. Responses with the status 206 or 304 are never stored.

**RFC 9111 compliance features:**
- **Multi-variant Vary:** Stores multiple response variants per URL based on `Vary` header values.
- **`s-maxage` priority:** Shared cache directive takes precedence over `max-age` for freshness.
- **`must-revalidate`:** Stale responses are not served without revalidation, except in the modes `force-cache` and `only-if-cached`.
- **`no-cache`:** Stored, but revalidated before use, except in the modes `force-cache` and `only-if-cached` or when the request sends `max-stale`.
- **`stale-while-revalidate`:** `lookup` reports it, but a session does not use it. In the default mode, a stale response is revalidated first.
- **Age header:** Responses served directly from cache include a corrected `Age` header (initial age + resident time).
- **Cached response timings:** Responses served directly from cache use zeroed network timings.
- **Request Cache-Control:** Honors `max-age`, `min-fresh`, `max-stale`, `no-store`, and `no-cache` directives from the request.
- **Unsafe method invalidation:** POST, PUT, DELETE, and PATCH requests invalidate matching cached entries when the response status is 2xx or 3xx.
- **LRU eviction across variants:** Size-based eviction considers all variants for each key. A single body larger than `maxSize` replaces all other entries.
- **Request that you pass in:** `lookup`, `evaluate` and `store` resolve a relative `url` against `baseURL`. Without `baseURL`, a relative `url` is used as it is and matches only the same text. They ignore the letter case of header names. An invalid URL or header throws `ERR_VALIDATION`, and the cache does not change. `store` does not check them if it ignores the response because of its method, status or `no-store`. `delete` and `cacheKey` do not resolve the URL.
- **Mode and `no-store`:** `evaluate` takes the mode from its second argument or from the constructor, not from `req.cache`. `store` does not check the request for `no-store`, so call it only if `evaluate` returned `shouldStore: true`.
- **Security options:** An entry is used only for a request with the same TLS, proxy, DNS and profile options and the same HTTP credentials as the request that stored it. For example, a response to a request with `insecure: true` is never given to a request that verifies certificates. The `host` header counts too. Cookies and all other headers count only through `Vary`. See [Cache Options](configuration.md#cache-options).

```typescript
function parseCacheControl(value: string): CacheDirectives;

interface CacheDirectives {
  maxAge?: number;
  sMaxAge?: number;
  noCache: boolean;
  noStore: boolean;
  mustRevalidate: boolean;
  proxyRevalidate: boolean;
  public: boolean;
  private: boolean;
  immutable: boolean;
  staleWhileRevalidate?: number;
  staleIfError?: number;
  minFresh?: number;
  maxStale?: number;      // Infinity for `max-stale` without a value
}
```

### `CacheEntry`

```typescript
interface CacheEntry {
  key: string;
  status: number;
  statusText: string;
  headers: Record<string, string>;
  rawHeaders?: Array<[string, string]>; // Default: the entries of `headers`
  body: Buffer;
  httpVersion: string;
  url: string;
  storedAt: number;                     // Timestamp in milliseconds
  etag?: string;
  lastModified?: string;
  directives: CacheDirectives;
  varyFields: string[];
  varyHeaders: Record<string, string>;
  bodySize: number;                     // Bytes
  lastAccessedAt: number;               // Counter for the LRU order, not a time
  correctedInitialAge?: number;         // Seconds
}
```

### `CacheMode`

```typescript
type CacheMode = "default" | "no-store" | "no-cache" | "force-cache" | "only-if-cached";
```

- `"default"` — Serve fresh cached responses; conditionally revalidate stale ones.
- `"no-store"` — Never read from or write to the cache. An unsafe method still removes the entries of its URL after a 2xx or 3xx response.
- `"no-cache"` — Always revalidate with the origin server.
- `"force-cache"` — Serve cached responses regardless of freshness.
- `"only-if-cached"` — Return cached response regardless of freshness, or 504 Gateway Timeout.

A session without an active cache ignores the mode. See [Cache Options](configuration.md#cache-options).

### `CacheConfig`

```typescript
interface CacheConfig {
  enabled?: boolean;       // Default: true. Only a session reads it
  maxEntries?: number;     // Default: 1000
  maxSize?: number;        // Default: 50 MiB
  mode?: CacheMode;        // Default: "default". Used when the request has no `cache` option
}
```

---

## HSTS

### `HSTSStore`

RFC 6797 HTTP Strict Transport Security implementation.

```typescript
class HSTSStore {
  constructor(config?: HSTSConfig);
  parseHeader(host: string, value: string, isSecure: boolean): void;
  isSecure(host: string): boolean;
  upgradeURL(urlString: string): string;
  toJSON(): string;
  loadJSON(json: string): void;
  get size(): number;
  clear(): void;
}
```

Ignores HSTS headers from non-secure origins and IP addresses. `max-age=0` removes the policy. Supports `includeSubDomains` with domain hierarchy walking. Preloaded entries use a 20-year expiration.

**Persistence:** Use `toJSON()` to serialize the policy store to disk and `loadJSON()` to restore it. Expired entries are automatically excluded during serialization.

```typescript
interface HSTSConfig {
  enabled?: boolean;           // Default: true. Only a session reads it
  preload?: HSTSPreloadEntry[];
}

interface HSTSPreloadEntry {
  host: string;
  includeSubDomains?: boolean;
}

interface HSTSEntry {
  host: string;
  expires: number;             // Timestamp in milliseconds
  includeSubDomains: boolean;
}
```

`toJSON()` returns an array of `HSTSEntry` as JSON.

---

## DNS

### `DNSConfig`

The `dns` option of a session.

```typescript
interface DNSConfig {
  doh?: DoHConfig;
  httpsRR?: boolean;
}
```

A session uses `doh` only to look up HTTPS records for [ECH](#echoptions) with stealth TLS. It gets the addresses for its connections from the system resolver, so DNS-over-HTTPS does not hide the host names. `httpsRR: false` does not turn off the lookup when `doh` is set. See [DNS Options](configuration.md#dns-options).

### `DoHResolver`

DNS-over-HTTPS resolver using wire-format queries (RFC 8484).

```typescript
class DoHResolver {
  constructor(config: DoHConfig);
  query(name: string, type: "A" | "AAAA" | "HTTPS" | "SVCB", signal?: AbortSignal): Promise<DNSRecord[]>;
  getCache(): DNSCache;
}
```

Supports both GET (base64url query parameter) and POST (binary body) methods. Bootstraps the DoH server's own hostname via system DNS to avoid circular dependency. Default timeout: 5 seconds. Max response: 65,535 bytes. Uses EDNS(0) with padding by default to improve DNS privacy (RFC 6891, RFC 7830). `query()` rejects with a plain `Error` when the server fails or takes too long.

```typescript
interface DoHConfig {
  server: string;
  method?: "GET" | "POST";  // Default: "POST"
  timeout?: number;         // Default: 5000 ms
  bootstrap?: boolean;      // Default: true
  cache?: DNSCacheConfig;
}

interface DNSRecord {
  name: string;
  type: number;             // See RTYPE
  ttl: number;              // Seconds
  data: Buffer;             // Raw record data
}

const RTYPE: { readonly A: 1; readonly AAAA: 28; readonly HTTPS: 65; readonly SVCB: 64 };
```

### `HTTPSRRResolver`

Queries HTTPS DNS records (RFC 9460) and also reads SVCB records in the answer.

```typescript
class HTTPSRRResolver {
  constructor(dohConfig?: DoHConfig, logger?: Logger);
  resolve(hostname: string, signal?: AbortSignal): Promise<HTTPSRRResult | null>;
}
```

```typescript
interface HTTPSRRResult {
  svcb: SVCBRecord[];
  echConfigList?: Buffer;
  alpn?: string[];
  addresses: ResolvedAddress[];
  port?: number;
}

interface SVCBRecord {
  priority: number;           // 0 for an alias record
  target: string;
  alpn?: string[];
  port?: number;
  ipv4Hints?: string[];
  ipv6Hints?: string[];
  echConfigList?: Buffer;
  noDefaultAlpn?: boolean;
}

interface ResolvedAddress {
  address: string;
  family: 4 | 6;
}

// Parameter keys of SVCB and HTTPS records (RFC 9460)
const SvcParamKey: {
  readonly MANDATORY: 0;
  readonly ALPN: 1;
  readonly NO_DEFAULT_ALPN: 2;
  readonly PORT: 3;
  readonly IPV4HINT: 4;
  readonly ECH: 5;
  readonly IPV6HINT: 6;
  readonly DOHPATH: 7;
};
```

`resolve()` returns `null` when the host has no service records and when the lookup fails. Without `dohConfig` it always returns `null`, because the system resolver of Node.js cannot query these records.

### `DNSCache`

TTL-aware LRU DNS cache.

```typescript
class DNSCache {
  constructor(config?: DNSCacheConfig);
  get(name: string, type: string): DNSRecord[] | undefined;
  set(name: string, type: string, records: DNSRecord[]): void;
  clear(): void;
  get size(): number;
}
```

```typescript
interface DNSCacheConfig {
  maxEntries?: number;   // Default: 500
  minTTL?: number;       // Default: 30 seconds
  maxTTL?: number;       // Default: 86400 seconds (24 hours)
  pinning?: boolean;     // Default: true
}

interface DNSCacheEntry {
  records: DNSRecord[];
  storedAt: number;
  ttl: number;
  lastAccessedAt: number;
  pinnedAddresses?: Set<string>;
}
```

With `pinning`, `set()` throws an `Error` when a name whose A or AAAA records are still in the cache gets an address of that type that was not in the first answer. If two `query()` calls for the same name and type run at the same time, the second answer can be refused when the server rotates its addresses. Set `pinning: false` to avoid it.

---

## Proxy

### Environment Variable Resolution

```typescript
function resolveEnvProxy(url: string): string | undefined
```

Checks `HTTP_PROXY`/`http_proxy`, `HTTPS_PROXY`/`https_proxy`, and `ALL_PROXY`/`all_proxy` based on URL scheme. The lowercase name has priority. Respects `NO_PROXY`/`no_proxy` with domain suffix and exact match support. The wildcard `*` works only as the whole value. Returns `undefined` when no proxy applies.

### Proxy Authentication

```typescript
function parseProxyAuthenticate(header: string): { scheme: ProxyAuthScheme; challenge: string } | null;
function parseDigestChallenge(challenge: string): DigestChallenge | null;
function buildDigestAuth(method: string, uri: string, auth: ProxyAuthConfig, challenge: DigestChallenge): string;
function buildBasicProxyAuth(auth: ProxyAuthConfig): string;
function buildProxyAuthorization(method: string, uri: string, auth: ProxyAuthConfig, proxyAuthHeader?: string): string | null;

type ProxyAuthScheme = "basic" | "digest" | "negotiate" | "ntlm";

interface ProxyAuthConfig {
  username: string;
  password: string;
  scheme?: ProxyAuthScheme;  // Default: "basic"
}

interface DigestChallenge {
  realm: string;
  nonce: string;
  qop?: string;
  opaque?: string;
  algorithm?: string;
  stale?: boolean;
  domain?: string;
}
```

These are helpers for your own code. For a proxy login, a session sends only Basic credentials to an HTTP proxy and the user name and password to a SOCKS5 proxy, both from `proxyAuth`.

Supports Basic (RFC 7617) and Digest (RFC 7616) proxy authentication with the MD5 algorithm. SHA-256 works only if the proxy puts the name in quotes. `parseDigestChallenge()` takes the text after `Digest `, which `parseProxyAuthenticate()` returns as `challenge`. `buildProxyAuthorization()` returns `null` for `negotiate` and `ntlm`, and for `digest` without a Digest challenge in `proxyAuthHeader`.

---

## WebSocket

### `WebSocketClient`

RFC 6455 WebSocket client with optional TLS fingerprinting and per-message deflate compression.

```typescript
class WebSocketClient extends EventEmitter {
  readonly url: string;
  state: "connecting" | "open" | "closing" | "closed";
  protocol: string;       // Subprotocol that the server chose, or an empty string

  constructor(url: string, options?: WebSocketOptions);
  sendText(data: string): void;
  sendBinary(data: Buffer): void;
  ping(data?: Buffer): void;
  close(code?: number, reason?: string): void;
}
```

The constructor starts the connection. It throws `ERR_VALIDATION` if the URL is invalid or does not use `ws:` or `wss:`, if `headers` is not a plain object, and if `timeout` is above 2147483647. The client always connects directly: it has no proxy option and ignores the proxy environment variables. `sendText()`, `sendBinary()` and `ping()` throw `ERR_WS_NOT_OPEN` unless the state is `open`.

On an open connection, the `close()` method validates the close code: only `1000` and `3000`–`4999` are allowed. Any other integer throws `ERR_WS_INVALID_CLOSE_CODE`. Always pass an integer. Custom headers are validated to reject values containing CR, LF, or NUL characters. Such a header gives an `error` event with code `ERR_VALIDATION`.

While the state is `connecting`, `close()` cancels the connection. `close` then fires with code 1006, and `open` and `error` do not fire.

On an open connection, `close()` waits up to 30 seconds for the answer of the server. The state is then `closing`, and `message`, `ping` and `pong` can still fire until `close` fires.

`close` fires exactly once for each client, whatever ends the connection. If the connection cannot be established, or breaks with an error while it is open, `error` fires first and then `close` with code 1006. This includes a server that closes the connection during the upgrade (`ERR_WS_UPGRADE`). If the connection breaks after `close()`, only `close` fires.

Control frames (ping, pong, close) are validated to have payloads ≤ 125 bytes per RFC 6455 §5.5. `ping()` with more data throws an `Error`. So does `close()` with a reason of more than 123 bytes, and the client then stays in the state `closing`, so check the length first. Invalid data that the client detects gives an `error` event with code `ERR_WS_PROTOCOL`, then a `close` event: 1002 for an invalid frame, 1007 for invalid UTF-8 in a text message or corrupt compressed data, 1009 for a frame of more than 128 MiB or a fragmented message of more than 64 MiB, both before decompression. After `close()`, such data gives only the `close` event.

**Events:**

| Event | Arguments | Description |
|-------|-----------|-------------|
| `open` | — | Connection established |
| `message` | `data: string \| Buffer`, `isBinary: boolean` | Message received |
| `close` | `code: number`, `reason: string` | Connection closed or could not be established. Fires once |
| `error` | `error: Error` | Error occurred |
| `ping` | `data: Buffer` | Ping frame received |
| `pong` | `data: Buffer` | Pong frame received |

The type `WebSocketEvents` has these arguments for typing your own helpers. The `on()` method does not use it.

```typescript
interface WebSocketEvents {
  open: [];
  message: [data: string | Buffer, isBinary: boolean];
  close: [code: number, reason: string];
  error: [error: Error];
  ping: [data: Buffer];
  pong: [data: Buffer];
}
```

```typescript
interface WebSocketOptions {
  impersonate?: string;
  stealth?: boolean;
  headers?: Record<string, string>;
  protocols?: string[];
  insecure?: boolean;
  tls?: Pick<TLSOptions, "crl">;  // Certificate revocation lists. Refused with stealth.
  timeout?: number;       // Limit in milliseconds for connecting, and again for the upgrade. An open connection has no limit.
  compress?: boolean;     // Enable permessage-deflate (RFC 7692)
}
```

An unknown name in `impersonate` is ignored, without an error. The client then connects without that profile. Check the name with `getProfile()` first.

### Per-Message Deflate

```typescript
class PerMessageDeflate {
  constructor(params: DeflateParams);
  decompress(data: Buffer): Promise<Buffer>;
  compress(data: Buffer): Promise<Buffer>;
  close(): void;
}

function buildDeflateOffer(): string;
function parseDeflateResponse(header: string): DeflateParams | null;

interface DeflateParams {
  serverNoContextTakeover: boolean;
  clientNoContextTakeover: boolean;
  serverMaxWindowBits: number;  // 15 if the server does not send it
  clientMaxWindowBits: number;  // 15 if the server does not send it
}
```

`WebSocketClient` uses these with `compress: true`. `parseDeflateResponse()` returns `null` if the header does not contain `permessage-deflate`.

---

## Server-Sent Events

### `SSEParser`

Incremental parser for `text/event-stream` payloads. It handles UTF-8 BOM stripping, CRLF boundaries across chunks, comments, `event`, `data`, `id`, and `retry` fields.

```typescript
class SSEParser {
  feed(text: string): void;
  pull(): ServerSentEvent | null;  // Next event, or null if there is none yet
  flush(): void;                   // Call it at the end of the stream
}
```

`feed()` throws an `Error` for a line of more than 65,536 characters or an event with more than 1,048,576 characters of data, where each `data` line counts one more. The length is that of a JavaScript string. An `id` or `retry` field without `data` takes effect with the next event that has data.

### `parseSSEStream(stream)`

Consumes a Node.js readable stream and yields parsed server-sent events as they arrive. If the stream fails, the loop throws the error.

```typescript
function parseSSEStream(stream: Readable): AsyncGenerator<ServerSentEvent, void, undefined>
```

### `SSEClient`

EventEmitter-based SSE client with automatic reconnection, `Last-Event-ID` tracking, and server-provided retry delay support. The `fetch` option supplies the actual HTTP transport.

- **Lost stream:** The client reconnects after the retry delay. It emits `error` only when there is a listener.
- **Failed connection or a status other than 200:** The client always emits `error`, which ends the process without a listener. Status 204 and a 4xx status other than 408 and 429 also close the client. After any other status it reconnects.
- **Retries:** `maxRetries` limits the reconnects since the last stream that opened, also the first one after that stream. With `maxRetries: 0`, the client never reconnects.

For the request in `fetch`, use `timeout.connect` and `timeout.response`. A numeric timeout or `total` also ends the open stream. `close()` destroys the `body` that `fetch` returned if it is a Node.js stream, which frees its connection.

```typescript
class SSEClient extends EventEmitter {
  readonly url: string;
  state: "connecting" | "open" | "closed";
  constructor(url: string, options: SSEClientOptions);
  close(): void;
}
```

```typescript
interface SSEClientOptions {
  headers?: Record<string, string>;  // The constructor refuses a Headers object with ERR_VALIDATION
  retryMs?: number;         // Default: 3000. The `retry` field of a complete event with data replaces it
  maxRetries?: number;      // Default: Infinity
  fetch: (url: string, headers: Record<string, string>) => Promise<SSEFetchResult>;
}

interface SSEFetchResult {
  status: number;
  headers: Record<string, string>;
  body: AsyncIterable<Buffer | string>;
}
```

`fetch` gets the `headers` option together with `accept`, `cache-control` and, once an event with data had an `id`, `last-event-id`. An empty `id` does not clear it. Send them with the request.

**Events:**

| Event | Arguments | Description |
|-------|-----------|-------------|
| `open` | — | Stream opened. Fires again after each reconnect |
| `event` | `event: ServerSentEvent` | Event received, whatever its `event` field is |
| `error` | `error: Error` | Connection or stream failed |
| `close` | — | `close()` was called, or the client stopped reconnecting |

```typescript
interface SSEClientEvents {
  open: [];
  event: [event: ServerSentEvent];
  error: [error: Error];
  close: [];
}
```

---

## Security Utilities

### `validateUrlSafety(url, options?)`

Validates a URL before outbound requests when SSRF protection is needed. It checks maximum URL length (65,535 characters), dangerous ports, and literal private/reserved IP hosts.

```typescript
function validateUrlSafety(
  url: string,
  options?: {
    allowPrivateIPs?: boolean;
    allowDangerousPorts?: boolean;
  },
): void
```

Both options default to `false`, so both checks run. Throws `NLcURLError` with code `ERR_VALIDATION` if the URL is unsafe. `blockPrivateIPs` also checks the DNS results of a request, if it does not use a proxy.

### `verifyIntegrity(body, integrity)`

Subresource Integrity (SRI) verification based on the W3C spec. Supports `sha256`, `sha384`, and `sha512` with base64 or base64url encoding.

```typescript
function verifyIntegrity(body: Buffer, integrity: string): boolean
```

Accepts space-separated integrity strings — only the hashes with the strongest algorithm in the list count. Returns `true` if one of them matches, and `false` if none matches or no hash has a supported algorithm. Options after a `?` are ignored.

### `ReferrerPolicy`

W3C Referrer-Policy implementation with all 8 policy values.

```typescript
type ReferrerPolicy =
  | "no-referrer"
  | "no-referrer-when-downgrade"
  | "origin"
  | "origin-when-cross-origin"
  | "same-origin"
  | "strict-origin"
  | "strict-origin-when-cross-origin"
  | "unsafe-url";

function parseReferrerPolicy(headerValue: string): ReferrerPolicy | undefined;
function computeReferrer(from: URL, to: URL, policy: ReferrerPolicy): string;
```

`parseReferrerPolicy` interprets comma-separated values per the spec (last recognized token wins) and returns `undefined` if it recognizes none. `computeReferrer` returns the Referer header value (or empty string to suppress). Automatically integrated into session redirect handling.

### XSRF/CSRF Protection

Configure `xsrfCookieName` and `xsrfHeaderName` on a session to send the value of the named cookie as a request header:

```typescript
import { createSession } from "nlcurl";

const session = createSession({
  xsrfCookieName: "XSRF-TOKEN",
  xsrfHeaderName: "X-XSRF-TOKEN",
});
```

The value comes from a jar cookie that is sent with the same request, so the domain and path rules of cookies apply. The header is sent only over HTTPS. It is missing when no jar cookie with this name matches the URL, or when the caller sends a cookie with this name. A header that the caller sets is not changed.

On a redirect to the same origin, the value is chosen again for the new URL. A redirect to another origin removes this header and `x-xsrf-token`, and the header is not added again for the rest of the redirects.

---

## HTTP Utilities

### `FormData`

Multipart form-data encoder (RFC 7578).

```typescript
class FormData {
  constructor();
  append(name: string, value: FormValue): this;
  get contentType(): string;
  getBoundary(): string;
  encode(): Buffer;
}

type FormValue = string | FormFile;

interface FormFile {
  data: Buffer;
  filename: string;
  contentType?: string;     // Default: "application/octet-stream"
}
```

### Alt-Svc

```typescript
class AltSvcStore {
  constructor(config?: { maxEntries?: number; enabled?: boolean });
  parseHeader(origin: string, headerValue: string): void;
  lookup(origin: string): AltSvcEntry | undefined;
  toJSON(): string;
  loadJSON(json: string): void;
  clear(origin: string): void;
  clearAll(): void;
  get size(): number;
}

interface AltSvcEntry {
  alpn: string;       // e.g. "h2"
  host: string;
  port: number;
  maxAge: number;     // Seconds
  persist: boolean;
  storedAt: number;   // Timestamp in milliseconds
}
```

`maxEntries` defaults to 1000. `enabled` has no effect. A session stores the entries under an origin that always has a port, so use `lookup("https://example.com:443")` for `https://example.com/`. `lookup()` returns the first entry that has not expired.

### Early Hints

```typescript
function parseLinkHeader(linkHeader: string): EarlyHint[];

interface EarlyHint {
  uri: string;
  rel?: string;
  as?: string;
  type?: string;
  crossorigin?: boolean;    // true if the link has the parameter, whatever its value is
}

type EarlyHintsCallback = (hints: EarlyHint[]) => void;
```

The `onEarlyHints` request option is called for each 103 response with a `Link` header. It works only for HTTP/1.1 requests without `stream`.

### Compression

```typescript
function compressBody(body: Buffer, encoding: RequestEncoding): Promise<Buffer>;
function shouldCompress(bodySize: number): boolean;   // Threshold: ≥ 1024 bytes

type RequestEncoding = "gzip" | "deflate" | "br";
```

`compressBody()` always compresses. The `compressBody` request option compresses string and binary bodies of at least 1024 bytes, if the request has no `Content-Encoding` header. Objects, forms, `Blob`, `File` and streams are sent uncompressed.

---

## Middleware

### Interceptors

```typescript
type RequestInterceptor = (request: NLcURLRequest) => NLcURLRequest | Promise<NLcURLRequest>;
type ResponseInterceptor = (response: NLcURLResponse) => NLcURLResponse | Promise<NLcURLResponse>;
```

Interceptors execute sequentially in registration order. Each interceptor receives the output of the previous one.

### Rate Limiter

```typescript
interface RateLimitConfig {
  maxRequests: number;
  windowMs: number;
}
```

Token-bucket algorithm with full batch refill per time window. When tokens are exhausted, requests are queued and drained automatically after the next refill.

### Retry-After Parsing

```typescript
function parseRetryAfter(value: string): number | undefined;
function getRetryAfterMs(headers: Record<string, string>): number | undefined;
```

Supports both integer seconds and HTTP-date formats per RFC 7231. Both functions return milliseconds, or `undefined` for a missing or invalid value. `getRetryAfterMs()` needs lowercase header names, as in `response.headers`.

---

## Logging

### `LogLevel` and `LogBindings`

```typescript
type LogLevel = "debug" | "info" | "warn" | "error" | "silent";
type LogBindings = Record<string, unknown>;
```

### `Logger` Interface

```typescript
interface Logger {
  debug(message: string, ...args: unknown[]): void;
  info(message: string, ...args: unknown[]): void;
  warn(message: string, ...args: unknown[]): void;
  error(message: string, ...args: unknown[]): void;
}
```

### `ConsoleLogger`

Outputs to stderr in the format `[nlcurl:component:level] message`, or `[nlcurl:level] message` without a prefix. The default level is `"warn"`. The `component` binding of `child()` is added to the prefix. Other bindings are not written.

```typescript
class ConsoleLogger implements Logger {
  constructor(level?: LogLevel, prefix?: string, bindings?: LogBindings);
  child(bindings: LogBindings): ConsoleLogger;
  setLevel(level: LogLevel): void;
  debug(message: string, ...args: unknown[]): void;
  info(message: string, ...args: unknown[]): void;
  warn(message: string, ...args: unknown[]): void;
  error(message: string, ...args: unknown[]): void;
}
```

### `JsonLogger`

Outputs structured JSON to stderr, one object per line with `timestamp`, `level`, `message`, `service`, the bindings and, for further arguments, `metadata`. The defaults are the level `"warn"` and the service `"nlcurl"`.

```typescript
class JsonLogger implements Logger {
  constructor(level?: LogLevel, service?: string, bindings?: LogBindings);
  child(bindings: LogBindings): JsonLogger;
  setLevel(level: LogLevel): void;
  debug(message: string, ...args: unknown[]): void;
  info(message: string, ...args: unknown[]): void;
  warn(message: string, ...args: unknown[]): void;
  error(message: string, ...args: unknown[]): void;
}
```

### `SILENT_LOGGER`

A no-op logger that discards all messages.

```typescript
const SILENT_LOGGER: Logger
```

### `setDefaultLogger(logger)` / `getDefaultLogger()`

```typescript
function setDefaultLogger(logger: Logger): void;
function getDefaultLogger(): Logger;
```

Get or set the process-wide default logger. Sessions created without an explicit logger use the default (initially `ConsoleLogger("warn")`).
