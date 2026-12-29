import { createHmac, randomBytes } from "node:crypto";
import type { AuthConfig } from "../core/auth.js";
import type { NLcURLRequest } from "../core/request.js";
import { getProfile } from "../fingerprints/database.js";
import type { BrowserProfile } from "../fingerprints/types.js";
import type { TLSOptions } from "../tls/types.js";
import { originOf } from "./url.js";

type KeyPart = string | number | boolean | Uint8Array | null | undefined | readonly KeyPart[];

/** The keys hold credentials, so they are only comparable inside this process. */
const PROCESS_KEY = randomBytes(32);

/**
 * Hash a list of values into a key. Lists keep their order and borders, and bytes never equal text.
 *
 * @param {readonly KeyPart[]} parts - Values in a fixed order.
 * @returns {string} Key that is equal only for equal values.
 */
export function hashKey(parts: readonly KeyPart[]): string {
  return createHmac("sha256", PROCESS_KEY)
    .update(JSON.stringify(encodePart(parts)))
    .digest("base64");
}

function encodePart(part: KeyPart): unknown {
  if (part === undefined) return null;
  if (part instanceof Uint8Array) return { bytes: Buffer.from(part.buffer, part.byteOffset, part.byteLength).toString("base64") };
  return Array.isArray(part) ? part.map(encodePart) : part;
}

/**
 * List the options that decide which server certificate and which client identity a TLS connection has.
 *
 * @param {TLSOptions} [tls] - TLS options.
 * @returns {KeyPart[]} Values for {@link hashKey}.
 */
export function tlsKeyParts(tls: TLSOptions = {}): KeyPart[] {
  return [tls.ca, tls.crl, tls.pinnedPublicKey, tls.cert, tls.key, tls.passphrase, tls.pfx];
}

/**
 * List the data of a browser profile. Extensions count by their type.
 *
 * @param {BrowserProfile} [profile] - Browser profile.
 * @returns {KeyPart} Value for {@link hashKey}.
 */
export function profileKeyPart(profile: BrowserProfile | undefined): KeyPart {
  if (!profile) return undefined;
  const { tls, h2, headers } = profile;
  return [
    [profile.name, profile.browser, profile.version],
    [tls.recordVersion, tls.clientVersion, tls.cipherSuites, tls.compressionMethods, tls.extensions.map(({ type }) => type), tls.supportedGroups, tls.signatureAlgorithms, tls.alpnProtocols, tls.grease, tls.randomSessionId],
    [tls.certCompressAlgorithms, tls.keyShareGroups, tls.pskKeyExchangeModes, tls.supportedVersions, tls.ecPointFormats, tls.tokenBindingParams, tls.delegatedCredentials, tls.recordSizeLimit, tls.applicationSettings],
    [h2.settings.map(({ id, value }) => [id, value]), h2.windowUpdate, h2.pseudoHeaderOrder, h2.priorityFrames?.map(({ streamId, exclusive, dependsOn, weight }) => [streamId, exclusive, dependsOn, weight]), h2.headerOrder],
    [headers.headers, headers.userAgent],
  ];
}

/** The start of a header that {@link buildAuthHeader} makes for these credentials, if its end is different for each request. */
function changingHeaderStart(auth: AuthConfig | undefined): string | undefined {
  if (auth?.type === "digest") return `Digest username="${auth.username}", `;
  if (auth?.type === "aws-sigv4") return `AWS4-HMAC-SHA256 Credential=${auth.awsAccessKeyId}/`;
  return undefined;
}

/** Return the credentials of a request. Configured credentials count by themselves when there is no header, or when it is different for each request. */
function credentialsPart(auth: AuthConfig | undefined, header: string | undefined): KeyPart {
  const start = changingHeaderStart(auth);
  if (!auth || (header && !(start && header.startsWith(start)))) return header;
  return [auth.type, auth.username, auth.password, auth.token, auth.awsRegion, auth.awsService, auth.awsAccessKeyId, auth.awsSecretKey, auth.awsSessionToken];
}

/**
 * Return the key of the connections and TLS session tickets that a request may use.
 * Requests with the same key go to the same server over the same route, with the same security options and client certificate.
 * HTTP credentials do not count, because a login of several steps (NTLM) must stay on one connection.
 *
 * @param {NLcURLRequest} request - Request with its final URL, headers (names in lower case), proxy and session defaults.
 * @param {BrowserProfile} [profile] - Browser profile of the request.
 * @returns {string} Key that does not reveal its input.
 */
export function transportKey(request: NLcURLRequest, profile: BrowserProfile | undefined = request.impersonate ? getProfile(request.impersonate) : undefined): string {
  const { headers = {}, dns, ech } = request;
  const { doh } = dns ?? {};
  const echConfigList = typeof ech?.echConfigList === "string" ? Buffer.from(ech.echConfigList, "base64") : ech?.echConfigList;
  return hashKey([
    [originOf(request.url), headers["host"]],
    [request.stealth ?? false, request.insecure ?? false, ...tlsKeyParts(request.tls)],
    [request.proxy, request.proxyAuth, request.dnsFamily, request.blockPrivateIPs ?? false, request.blockDangerousPorts ?? false],
    [dns?.httpsRR ?? true, doh && [doh.server, doh.method, doh.timeout, doh.bootstrap, doh.cache && [doh.cache.maxEntries, doh.cache.minTTL, doh.cache.maxTTL, doh.cache.pinning]]],
    [ech?.enabled ?? true, echConfigList, ech?.grease, ech?.maxRetries],
    [request.httpVersion, profileKeyPart(profile), request.ja3, request.akamai, request.headerOrder],
  ]);
}

/**
 * Return the key of the cached responses that a request may use. Besides the options of {@link transportKey}, the HTTP and proxy authorization count. Cookies and other headers do not.
 *
 * @param {NLcURLRequest} request - Request with header names in lower case. A relative URL counts as one unknown server.
 * @returns {string} Key that does not reveal its input.
 */
export function cacheIdentity(request: NLcURLRequest): string {
  const { headers = {} } = request;
  const url = URL.canParse(request.url) ? request.url : "relative:";
  return hashKey([transportKey({ ...request, url }), credentialsPart(request.auth, headers["authorization"]), headers["proxy-authorization"]]);
}

/** Copy the bytes and the list of an option, so that later changes by the caller have no effect. */
function copy<T extends string | Buffer | Array<string | Buffer> | undefined>(value: T): T {
  if (Array.isArray(value)) return value.map((item) => copy(item)) as T;
  return (value instanceof Uint8Array ? Buffer.from(value) : value) as T;
}

/** The options that decide about connections and are objects or lists of the caller. */
type ConnectionOptions = Pick<NLcURLRequest, "tls" | "ech" | "dns" | "auth" | "proxyAuth" | "headerOrder">;

/**
 * Copy the options that decide about connections. The key, the cache and the handshake then use the same values.
 *
 * @param {ConnectionOptions} request - Request, or only these options.
 * @returns {ConnectionOptions} Copies of the options.
 */
export function snapshotOptions(request: ConnectionOptions): ConnectionOptions {
  const { tls, ech, dns, auth, proxyAuth, headerOrder } = request;
  return {
    tls: tls && { ...tls, cert: copy(tls.cert), key: copy(tls.key), pfx: copy(tls.pfx), ca: copy(tls.ca), pinnedPublicKey: copy(tls.pinnedPublicKey), crl: copy(tls.crl) },
    ech: ech && { ...ech, echConfigList: copy(ech.echConfigList) },
    dns: dns && { ...dns, doh: dns.doh && { ...dns.doh, cache: dns.doh.cache && { ...dns.doh.cache } } },
    auth: auth && { ...auth },
    proxyAuth: proxyAuth && [...proxyAuth],
    headerOrder: headerOrder && [...headerOrder],
  };
}
