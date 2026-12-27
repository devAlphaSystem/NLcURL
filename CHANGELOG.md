#### Added

- Stealth TLS 1.3 accepts Brotli-compressed server certificates when the browser profile offers that algorithm.
- Stealth TLS 1.2 supports X25519 key exchange when offered by the browser profile.
- WebSocketClient supports tls.crl for wss connections using Node.js TLS; stealth TLS rejects this option.

#### Changed

- Connection limits include opening connections, with defaults of six per origin and 64 total.
- HTTP/2 requests wait for available server streams instead of opening additional connections.
- Connections and TLS tickets require matching security settings, proxy routes, client certificates, and browser profiles.
- HTTP header values must fit Latin-1, including values supplied by authentication and request interceptors.
- For HTTPS, ech.enabled: true and ech.echConfigList require stealth TLS; ech.grease: true is rejected unless ech.enabled is false.
- Stealth TLS requires subject alternative names for hostname verification instead of certificate common names.
- HTTPS connections skip HTTPS DNS record lookups unless stealth TLS needs an ECH configuration.
- Redirects, retries, Digest challenges, throwOnError, and failing response interceptors close discarded body streams.
- In-flight requests retain connection options when callers later modify their buffers or arrays.

#### Removed

- Stealth TLS 1.2 no longer accepts SHA-1 signatures in ServerKeyExchange messages.

#### Fixed

- Stealth TLS verifies certificate chain signatures and enforces CA usage, path length, and name constraints.
- Stealth TLS requires valid server handshake proofs even with insecure enabled.
- Node.js TLS verifies hostnames and pinnedPublicKey when resuming TLS sessions.
- HTTPS requests honor tls.crl with Node.js TLS; stealth TLS rejects unsupported revocation lists.
- Cached responses remain separate across security settings, proxy routes, client certificates, and HTTP credentials.
- Cross-origin redirects and interceptor URL changes strip caller cookies, authorization, proxy authorization, and XSRF headers.
- Private-IP blocking covers baseURL resolution, interceptor-selected URLs, expanded IPv6 addresses, and IPv4 addresses embedded in IPv6.
- Cookies without Domain stay on their exact host; __Host- cookies reject any Domain attribute.
- Netscape cookie files preserve host-only scope, including __Host- cookies exported by version 0.16.
- Cookie imports accept curl HttpOnly rows, IPv6 hosts, empty values, and case-insensitive boolean flags.
- Same-origin redirects retain caller cookies, which override same-name jar cookies while jar cookies respect each URL.
- Automatic XSRF headers use only jar cookies eligible for the current HTTPS URL.
- Interceptor-selected URLs receive matching HSTS policies, environment proxy settings, cookies, and authentication headers.
- Redirects honor HSTS policies, including policies received in redirect responses.
- Digest authentication answers challenges at the final same-origin URL, preserving its method and body.
- Redirect URLs discard embedded credentials, and their responses remain eligible for caching.
- Session requests inherit cacheConfig.mode unless they specify their own cache mode.
- CacheStore resolves baseURL and matches header names case-insensitively for storage and lookups.
- CacheStore rejects invalid URLs and headers without replacing existing cached entries.
- Request interceptors cannot introduce invalid methods, URLs, or headers into outgoing requests.
- Stealth TLS corrects ECH encryption and acceptance verification, including HelloRetryRequest handshakes.
- Stealth TLS stops connections when servers reject ECH instead of continuing the outer handshake.
- Stealth TLS rejects invalid handshake sequences, unoffered algorithms, and TLS downgrade markers.
- Stealth TLS handles fragmented handshake messages, including TLS 1.2 certificates larger than 16 KB.
- Stealth TLS connects when servers request an optional client certificate without requiring one.
- HTTP/1.1 connections remain reserved until responses finish and are discarded when servers close them.
- Stalled HTTP/1.1 uploads honor timeouts and abort signals for buffered and streamed requests.
- Aborting HTTP requests cancels active transfers, including streamed responses and proxy handshakes.
- Requests waiting for connections or HTTP/2 streams count that wait toward their total timeout.
- Closing sessions cancels connection attempts and rejects queued requests with ERR_SESSION_CLOSED.
- HTTP/2 stream failures leave other requests sharing the connection able to finish.
- After GOAWAY, HTTP/2 connections finish accepted transfers while new requests use another connection.
- Empty streamed responses remain empty despite Content-Encoding headers, including HEAD, 204, and 304 responses.
- Corrupt compressed response streams preserve errors for late listeners without requiring an existing error listener.
- SSEClient.close releases quiet response streams and discards responses arriving after closure.
- IPv6 literal URLs work for direct HTTP requests, SOCKS5 targets, and WebSocket connections.
- TLS connections omit SNI for IP addresses while retaining certificate identity verification.
- HTTP CONNECT attempts fail when proxies close before completing their response.
- WebSocket failures emit error followed by one close event with code 1006; close() suppresses subsequent transport errors.
- WebSockets deliver messages received alongside upgrade responses before reporting connection closure.
- The CLI accepts uppercase HTTP/HTTPS schemes and rejects unsupported schemes before connecting.
- CLI Cookie headers combine with -b cookies, while -c jars follow redirects and save intermediate cookies.
- The CLI preserves explicit Accept-Encoding headers with --compressed, regardless of header-name case.
- Invalid requests returning ERR_VALIDATION are never retried, even with a custom retry predicate.