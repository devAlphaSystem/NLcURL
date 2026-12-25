# Changelog - v0.16.0

#### Added

- HTTP/1.1 and HTTP/2 requests accept ArrayBuffer, ArrayBufferView, Node.js FormData, and Blob bodies, preserving explicit Content-Type headers.
- Browser profile names accept underscores and latest aliases for Chrome, Firefox, Safari, Edge, and Tor.
- The CLI accepts joined short flags, attached values, and -- before URLs starting with dashes.
- CLI -S and --show-error display failed-request messages even when --silent is enabled.
- WebSocket close() during connection setup cancels establishment and emits only close with code 1006.

#### Changed

- httpVersion: "2" and CLI --http2 allow HTTP/1.1 fallback when servers cannot negotiate HTTP/2.
- ReadableStream request bodies are buffered once for reuse across 307/308 redirects, retries, and digest challenges.
- compressBody accepts ArrayBuffer and ArrayBufferView bodies and skips bodies with an existing Content-Encoding header.
- Stealth TLS connections stop buffering handshake data after negotiation and avoid copying trailing bytes.
- SOCKS handshakes read exact reply lengths without collecting chunks, concatenating them, or reinserting excess bytes.
- CLI --output skips converting response bodies to text before writing them to files.
- Repeated CLI --data, --data-ascii, and --data-raw values join with & and default to application/x-www-form-urlencoded unless Content-Type is supplied.
- The CLI rejects unknown flags, extra URLs, and values supplied to flags that accept none.
- Request bodies reject non-string primitives and Map/Set without toJSON; absent and null bodies remain allowed.
- Stealth TLS handshakes default to a 30-second timeout; an explicit zero disables the limit.

#### Fixed

- HTTP/1.1 and HTTP/2 streamed bodies report connection failures to readers, including listeners attached after failure.
- Truncated HTTP/1.1 streamed responses deliver received bytes before reporting an incomplete-body error.
- For streamed HTTP/1.1 and HTTP/2 responses, numeric timeout and timeout.total cover bodies; timeout.response alone ends at headers.
- Timed-out HTTP/1.1 streams close their connections; timed-out HTTP/2 streams cancel their server requests.
- Connection eviction and cleanup preserve active requests, including HTTP/2 streams; per-origin limits may temporarily be exceeded.
- HTTP/2 idle timeouts count from the end of the last stream.
- Connection pools remove closed sockets immediately and avoid reusing destroyed HTTP/1.1 connections.
- Explicit HTTP/1.1 requests retain their protocol across pooled connections and browser profiles.
- Secure WebSockets negotiate HTTP/1.1 with browser profiles even when servers also offer HTTP/2.
- Stealth TLS handshakes honor cancellation and use timeout.total when TLS and connection timeouts are unset.
- Redirects can revisit URLs after method or cookie changes, remaining bounded by maxRedirects.
- Redirect targets honor environment proxy settings and NO_PROXY; explicit proxy settings remain in effect.
- Followed HTTP/1.1 streamed redirects cannot feed their bodies into the next response.
- Request baseURL takes precedence over session baseURL when resolving relative URLs.
- Cached errors and only-if-cached misses honor throwOnError, including cached 404s and generated 504s.
- Cached responses, including 304 revalidations, preserve stream: true; newly streamed responses are not cached.
- Requests with Cache-Control: no-store do not populate the response cache.
- Unsafe requests invalidate cached GET/HEAD entries on 2xx/3xx responses at each redirect hop; OPTIONS/QUERY preserve them.
- Redirected responses are cached under their final request's URL and method.
- Redirect targets do not receive cache-added validators, and their 304s cannot revalidate the original URL.
- Standalone 304 responses are excluded from storage in the response cache.
- Alt-Svc header updates and JSON imports respect maxEntries without double-counting replaced entries.
- HTTP and SOCKS proxies preserve tunnel data arriving together with connection replies.
- HTTP/2 sends supplied GET and HEAD bodies and correctly completes requests with empty bodies.
- HTTP/2 supplies default Content-Type headers for strings, JSON, forms, and URLSearchParams unless explicitly provided.
- HTTP/2 uploads resume fully when SETTINGS or WINDOW_UPDATE increases available send capacity.
- HTTP/2 returns final responses after informational replies; HTTP/1.1 HEAD requests also skip informational responses.
- HTTP/2 buffered responses reject decompression failures instead of returning undecoded response bytes.
- HTTP/2 rejects oversized frames, invalid header blocks, and malformed RST_STREAM, GOAWAY, or WINDOW_UPDATE frames with ProtocolError.
- HTTP/2 header compression remains synchronized when headers arrive for streams that already timed out.
- HTTP/1.1 treats 204 and 304 responses as bodyless despite Content-Length or Transfer-Encoding headers.
- HTTP/1.1 parses chunked trailers correctly when they arrive across multiple reads.
- HTTP/1.1 enforces the combined 256 KB limit across status lines, headers, and trailers.
- Buffered HTTP/1.1 responses reject Content-Length above 128 MB; HEAD and streamed responses remain exempt.
- CLI stdout preserves binary response bytes without appending a newline.
- SSE clients and stream parsing preserve UTF-8 characters split across incoming chunks.
- SSE line limits apply per line, allowing large chunks containing many short events.
- SSEClient reconnects after body stream failures without an error listener; connection and listener errors still emit.
- With WebSocket compression negotiated, uncompressed fragments remain readable and messages arrive in frame order.
- WebSocket protocol violations close with 1002, invalid UTF-8 or compressed data with 1007, and oversized data with 1009.
- Failed WebSocket upgrades and invalid client headers release their underlying connection sockets.
- WebSocket connection timeouts stop applying after establishment, preserving quiet open connections.
- Stealth TLS 1.2/1.3 writes use records containing at most 16,384 plaintext bytes.
- Stealth TLS 1.2 correctly handles encrypted close notifications and fatal alert codes.
- Stealth TLS handshakes use distinct first and last GREASE extension types, including with ECH.