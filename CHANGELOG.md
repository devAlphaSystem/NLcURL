#### Changed

- HTTP, WebSocket, and SSE headers and HTTP params reject containers such as Headers, Map, and URLSearchParams; use records with entries stored as properties.
- Session and request maxResponseSize require nonnegative integer byte counts or Infinity.
- Session, request, and WebSocket timeout, dns.doh.timeout, retry.delay, and retry.jitter reject values above 2147483647 milliseconds.
- HTTP/1.1 chunked responses deliver arriving data without buffering each complete chunk.
- Integrity verification computes one body hash when comparing multiple supplied hashes.

#### Fixed

- HTTP/2 transport retries skip POST and PATCH after no-error stream resets; graceful GOAWAY still permits retrying unprocessed requests.
- Integrity checks require a matching hash from the strongest supplied algorithm, accepting base64url, unpadded hashes, and ignored suffix options.
- DNS cache pinning distinguishes IPv4 and IPv6 address bytes, ignores non-address records, and starts with the first address-bearing answer.
- Requests retain initial connection options, credentials, headers, params, and timeout settings, including during rate-limit waits.
- Buffered cache hits enforce maxResponseSize and reject oversized bodies with ERR_BODY_TOO_LARGE.
- Replacing an entry in a full cache preserves unrelated entries when the replacement fits configured limits.
- Cached and 304-revalidated responses preserve header casing and duplicate values through rawHeaders and getAll().
- Editing headers on 304-revalidated responses no longer changes stored cache headers.
- Cookie jars apply cookies received in 304 responses without replaying stored response cookies.
- HTTP proxy connections honor explicitly specified port 80 instead of using port 8080.
- NO_PROXY matches bracketed, unbracketed, compressed, and expanded forms of the same IPv6 address.
- Redirect responses without Location preserve redirectCount and do not trigger maxRedirects errors.
- Streamed HTTP/1.1 chunked and connection-delimited responses bypass the parser's buffered body-size limit.
- HTTP/1.1 rejects chunk sizes outside the safe integer range, including for streamed responses.
- Folded HTTP/1.1 headers preserve earlier values when the same header appears multiple times.
- Buffered HTTP/1.1 timings.firstByte measures final header arrival instead of full body receipt.
- Retry, SSE reconnect, and rate-limit timers cap individual waits at 2147483647 milliseconds to prevent overflow.
- Retry-After accepts whole seconds or valid HTTP dates in UTC, interpreting two-digit years at most 50 years ahead.
- Request body and callback failures preserve cross-realm Errors; non-Error body failures produce ERR_UNKNOWN with or without AbortSignal.
- SSEClient stops reconnecting after HTTP 204; closure emits close once and suppresses subsequent events.
- SSEClient reports exceptions from close listeners when closure follows rejected responses or exhausted retries.
- WebSocket close() ends unanswered close handshakes after 30 seconds and emits close code 1006.