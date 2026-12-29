import * as net from "node:net";
import { NLcURLError } from "./errors.js";
import { FormData } from "../http/form-data.js";

const VALID_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "QUERY"]);
const VALID_HTTP_VERSIONS = new Set(["1.1", "2", "3"]);
const VALID_DNS_FAMILIES = new Set([4, 6]);
const VALID_BACKOFF = new Set(["linear", "exponential"]);

const HEADER_NAME_RE = /^[!#$%&'*+\-.0-9A-Za-z^_`|~]+$/;

const HEADER_VALUE_FORBIDDEN_RE = /[\x00-\x08\x0a-\x1f\x7f]/;

/** Headers are sent as Latin-1, which keeps only the low byte of these characters. That byte can be a line break. */
const HEADER_VALUE_NOT_LATIN1_RE = /[^\x00-\xff]/;

/** Longest delay in milliseconds that a Node.js timer can hold. With a longer one, the timer fires at once. */
export const MAX_TIMER_DELAY = 2147483647;

/** Maximum URL length to prevent resource exhaustion. */
const MAX_URL_LENGTH = 65535;

/**
 * WHATWG fetch standard dangerous port blocklist.
 * https://fetch.spec.whatwg.org/#bad-port
 */
const DANGEROUS_PORTS = new Set([1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 77, 79, 87, 95, 101, 102, 103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 139, 143, 161, 179, 389, 427, 465, 512, 513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587, 601, 636, 993, 995, 1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669, 6697, 10080]);

/**
 * Check if an IP address (v4 or v6) is in a private/reserved range.
 * This covers RFC 1918, RFC 4193, loopback, link-local, broadcast, etc.
 *
 * Exported so that connection-time resolved addresses can be validated
 * (defense against DNS-rebinding SSRF, where a public hostname resolves
 * to a private/internal address).
 */
export function isPrivateIP(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split(".").map(Number);
    const [a, b] = parts;
    if (a === 10) return true;
    if (a === 172 && b! >= 16 && b! <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 127) return true;
    if (a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 100 && b! >= 64 && b! <= 127) return true;
    if (a === 192 && b === 0 && parts[2] === 0) return true;
    if (a === 192 && b === 0 && parts[2] === 2) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a === 198 && b === 51 && parts[2] === 100) return true;
    if (a === 203 && b === 0 && parts[2] === 113) return true;
    if (a! >= 224) return true;
    return false;
  }

  if (net.isIPv6(ip)) {
    const normalized = new URL(`http://[${ip.split("%")[0]}]/`).hostname.slice(1, -1);

    if (normalized === "::1") return true;
    if (normalized === "::") return true;
    if (/^fe[89ab][0-9a-f]:/.test(normalized)) return true;
    if (/^fe[cdef][0-9a-f]:/.test(normalized)) return true;
    if (normalized.startsWith("fc") || normalized.startsWith("fd")) return true;
    if (normalized.startsWith("64:ff9b:")) return true;
    if (normalized.startsWith("2002:")) return true;
    /** The last 32 bits of an IPv4-mapped (::ffff:a:b) or IPv4-compatible (::a:b) address. */
    const embedded = /^::(?:ffff:(?=.+:))?(?:([0-9a-f]+):)?([0-9a-f]+)$/.exec(normalized);
    if (embedded) {
      const high = parseInt(embedded[1] ?? "0", 16);
      const low = parseInt(embedded[2]!, 16);
      return isPrivateIP([high >> 8, high & 0xff, low >> 8, low & 0xff].join("."));
    }
    return false;
  }

  return false;
}

/**
 * Validates a URL for SSRF safety: checks port blocklist, private IP ranges,
 * and URL length. Call this before making outbound requests.
 *
 * @param {string} url - The URL to validate.
 * @param {object} [options] - Validation options.
 * @param {boolean} [options.allowPrivateIPs] - Skip private IP checks (default: false).
 * @param {boolean} [options.allowDangerousPorts] - Skip port blocklist (default: false).
 * @throws {NLcURLError} If the URL targets a dangerous port or private IP.
 */
export function validateUrlSafety(url: string, options?: { allowPrivateIPs?: boolean; allowDangerousPorts?: boolean }): void {
  if (url.length > MAX_URL_LENGTH) {
    fail(`URL exceeds maximum length of ${MAX_URL_LENGTH} characters`);
  }

  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    fail(`Invalid URL: ${url.substring(0, 100)}`);
    return;
  }

  if (!options?.allowDangerousPorts && parsed.port) {
    const port = parseInt(parsed.port, 10);
    if (DANGEROUS_PORTS.has(port)) {
      fail(`Request to dangerous port ${port} is blocked`);
    }
  }

  if (!options?.allowPrivateIPs) {
    const hostname = parsed.hostname;
    const bare = hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
    if (net.isIP(bare) && isPrivateIP(bare)) {
      fail(`Request to private/reserved IP address ${bare} is blocked`);
    }
  }
}

/**
 * Validates that a header name conforms to RFC 7230 token syntax.
 *
 * @param {string} name - The header name to validate.
 * @throws {NLcURLError} If the name contains invalid characters.
 */
export function validateHeaderName(name: string): void {
  if (!name || !HEADER_NAME_RE.test(name)) {
    fail(`Invalid HTTP header name: "${name.substring(0, 40)}"`);
  }
}

/**
 * Validates that a header value does not contain forbidden control characters or characters above U+00FF.
 *
 * @param {string} name - The header name (used in the error message).
 * @param {string} value - The header value to validate.
 * @throws {NLcURLError} If the value contains CR, LF, NUL, or other forbidden characters.
 */
export function validateHeaderValue(name: string, value: string): void {
  if (HEADER_VALUE_FORBIDDEN_RE.test(value)) {
    fail(`HTTP header "${name}" contains forbidden control characters`);
  }
  if (HEADER_VALUE_NOT_LATIN1_RE.test(value)) {
    fail(`HTTP header "${name}" contains characters outside Latin-1`);
  }
}

/**
 * Validates headers and converts their names to lower case.
 *
 * @param {...(Record<string, string> | undefined)} sources - Header maps. If a name occurs again, the last value wins.
 * @returns {Record<string, string>} New header map.
 * @throws {NLcURLError} If a name or a value is invalid.
 */
export function normalizeHeaders(...sources: Array<Record<string, string> | undefined>): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const source of sources) {
    for (const [name, value] of Object.entries(source ?? {})) {
      validateHeaderName(name);
      validateHeaderValue(name, value);
      headers[name.toLowerCase()] = value;
    }
  }
  return headers;
}

function fail(message: string): never {
  throw new NLcURLError(message, "ERR_VALIDATION");
}

/**
 * Asserts that the value is a non-empty string.
 *
 * @param {unknown} value - The value to check.
 * @param {string} label - A human-readable label for error messages.
 * @throws {NLcURLError} If the value is not a non-empty string.
 */
export function assertNonEmptyString(value: unknown, label: string): asserts value is string {
  if (typeof value !== "string" || value.length === 0) {
    fail(`${label} must be a non-empty string`);
  }
}

/**
 * Asserts that the value is a positive finite number.
 *
 * @param {unknown} value - The value to check.
 * @param {string} label - A human-readable label for error messages.
 * @throws {NLcURLError} If the value is not a positive finite number.
 */
export function assertPositiveNumber(value: unknown, label: string): asserts value is number {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    fail(`${label} must be a positive finite number`);
  }
}

/**
 * Asserts that the value is a non-negative integer.
 *
 * @param {unknown} value - The value to check.
 * @param {string} label - A human-readable label for error messages.
 * @throws {NLcURLError} If the value is not a non-negative integer.
 */
export function assertNonNegativeInt(value: unknown, label: string): asserts value is number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    fail(`${label} must be a non-negative integer`);
  }
}

/**
 * Asserts that a delay is not too long for a Node.js timer.
 *
 * @param {number | undefined} value - The delay in milliseconds.
 * @param {string} label - A human-readable label for error messages.
 * @throws {NLcURLError} If the delay is too long.
 */
export function assertTimerDelay(value: number | undefined, label: string): void {
  if (value !== undefined && value > MAX_TIMER_DELAY) {
    fail(`${label} must not be greater than ${MAX_TIMER_DELAY}`);
  }
}

/**
 * Asserts that the value belongs to a predefined set of allowed values.
 *
 * @template T
 * @param {unknown} value - The value to check.
 * @param {Set<T>} allowed - The set of allowed values.
 * @param {string} label - A human-readable label for error messages.
 * @throws {NLcURLError} If the value is not in the allowed set.
 */
export function assertEnum<T>(value: unknown, allowed: Set<T>, label: string): asserts value is T {
  if (!allowed.has(value as T)) {
    const names = [...allowed].map(String).join(", ");
    fail(`${label} must be one of: ${names}`);
  }
}

/**
 * Return whether an object, such as Headers or Map, keeps its entries outside its properties. They would be lost without a message.
 * Such types inherit `entries` and `forEach`. The entries are not read, because they can be getters.
 */
function hidesEntries(value: object): boolean {
  const prototype: object = Object.getPrototypeOf(value) ?? {};
  return value instanceof FormData || ("entries" in prototype && "forEach" in prototype);
}

/** Assert that the value is an object whose entries are its properties. */
function assertRecord(value: unknown, label: string): asserts value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value) || hidesEntries(value)) {
    fail(`${label} must be a plain object`);
  }
}

/**
 * Asserts that the value is a plain object (not null, not an array, and not a type such as Headers or Map that hides its entries).
 *
 * @param {unknown} value - The value to check.
 * @param {string} label - A human-readable label for error messages.
 * @throws {NLcURLError} If the value is not a plain object.
 */
export function assertPlainObject(value: unknown, label: string): asserts value is Record<string, unknown> {
  assertRecord(value, label);
  if (Object.hasOwn(value, "__proto__") || Object.hasOwn(value, "constructor") || Object.hasOwn(value, "prototype")) {
    fail(`${label} contains forbidden prototype pollution keys`);
  }
}

/**
 * Validates that a URL string is well-formed and uses one of the allowed schemes.
 *
 * @param {string} url - The URL to validate.
 * @param {Set<string>} [allowedSchemes] - Permitted URL schemes. Defaults to `http:` and `https:`.
 * @throws {NLcURLError} If the URL is invalid or uses a disallowed scheme.
 */
export function validateUrl(url: string, allowedSchemes = new Set(["http:", "https:"])): void {
  if (typeof url !== "string" || url.length === 0) {
    fail("url must be a non-empty string");
  }
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    fail(`Invalid URL: ${url}`);
    return;
  }
  if (!allowedSchemes.has(parsed.protocol)) {
    fail(`Unsupported URL protocol: ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    fail("URL must not contain embedded credentials (username:password)");
  }
}

/**
 * Validates a timeout value, accepting either a positive number or a TimeoutConfig object.
 *
 * @param {unknown} timeout - The timeout value to validate.
 * @throws {NLcURLError} If the timeout is not a valid number or TimeoutConfig.
 */
export function validateTimeout(timeout: unknown): void {
  if (timeout === undefined || timeout === null) return;
  if (typeof timeout === "number") {
    if (!Number.isFinite(timeout) || timeout <= 0) {
      fail("timeout must be a positive finite number");
    }
    assertTimerDelay(timeout, "timeout");
    return;
  }
  if (typeof timeout === "object" && !Array.isArray(timeout)) {
    const obj = timeout as Record<string, unknown>;
    for (const key of ["connect", "tls", "response", "total"] as const) {
      if (obj[key] !== undefined) {
        if (typeof obj[key] !== "number" || !Number.isFinite(obj[key]) || obj[key] <= 0) {
          fail(`timeout.${key} must be a positive finite number`);
        }
        assertTimerDelay(obj[key], `timeout.${key}`);
      }
    }
    return;
  }
  fail("timeout must be a number or a TimeoutConfig object");
}

/** Body types that JSON would turn into "{}", with what to use instead. */
const UNSUPPORTED_BODY_TYPES = new Map([
  ["Map", "Object.fromEntries(map)"],
  ["Set", "Array.from(set)"],
]);

/**
 * Refuses a request body that cannot be encoded.
 *
 * @param {unknown} body - The request body.
 * @throws {NLcURLError} If the body type is not supported.
 */
export function validateBody(body: unknown): void {
  if (body === undefined || body === null || typeof body === "string") return;
  if (typeof body !== "object") {
    fail(`Request body of type ${typeof body} is not supported. Use a string instead.`);
  }
  if (typeof (body as { toJSON?: unknown }).toJSON === "function") return;
  const type = Object.prototype.toString.call(body).slice(8, -1);
  const replacement = UNSUPPORTED_BODY_TYPES.get(type);
  if (replacement) {
    fail(`Request body of type ${type} is not supported. Use ${replacement} instead.`);
  }
}

/**
 * Validates all fields of a request descriptor.
 *
 * @param {Record<string, unknown>} input - The request fields to validate.
 * @throws {NLcURLError} If any field value is invalid.
 */
export function validateRequest(input: Record<string, unknown>): void {
  if (input["method"] !== undefined) {
    assertEnum(input["method"], VALID_METHODS, "method");
  }
  if (input["headers"] !== undefined && input["headers"] !== null) {
    assertPlainObject(input["headers"], "headers");
  }
  if (input["params"] !== undefined && input["params"] !== null) {
    assertRecord(input["params"], "params");
  }
  if (input["httpVersion"] !== undefined) {
    assertEnum(input["httpVersion"], VALID_HTTP_VERSIONS, "httpVersion");
  }
  if (input["dnsFamily"] !== undefined) {
    assertEnum(input["dnsFamily"], VALID_DNS_FAMILIES, "dnsFamily");
  }
  if (input["maxRedirects"] !== undefined) {
    assertNonNegativeInt(input["maxRedirects"], "maxRedirects");
  }
  if (input["maxResponseSize"] !== undefined && input["maxResponseSize"] !== Infinity) {
    assertNonNegativeInt(input["maxResponseSize"], "maxResponseSize");
  }
  validateTimeout(input["timeout"]);
  validateBody(input["body"]);
  if (input["impersonate"] !== undefined && input["impersonate"] !== null) {
    assertNonEmptyString(input["impersonate"], "impersonate");
  }
  if (input["proxy"] !== undefined && input["proxy"] !== null) {
    assertNonEmptyString(input["proxy"], "proxy");
  }
}

/**
 * Validates all fields of a session configuration object.
 *
 * @param {Record<string, unknown>} config - The session config fields to validate.
 * @throws {NLcURLError} If any field value is invalid.
 */
export function validateSessionConfig(config: Record<string, unknown>): void {
  if (config["baseURL"] !== undefined && config["baseURL"] !== null) {
    assertNonEmptyString(config["baseURL"], "baseURL");
  }
  if (config["headers"] !== undefined && config["headers"] !== null) {
    assertPlainObject(config["headers"], "headers");
  }
  if (config["httpVersion"] !== undefined) {
    assertEnum(config["httpVersion"], VALID_HTTP_VERSIONS, "httpVersion");
  }
  if (config["dnsFamily"] !== undefined) {
    assertEnum(config["dnsFamily"], VALID_DNS_FAMILIES, "dnsFamily");
  }
  if (config["maxRedirects"] !== undefined) {
    assertNonNegativeInt(config["maxRedirects"], "maxRedirects");
  }
  if (config["maxResponseSize"] !== undefined && config["maxResponseSize"] !== Infinity) {
    assertNonNegativeInt(config["maxResponseSize"], "maxResponseSize");
  }
  validateTimeout(config["timeout"]);
  if (config["impersonate"] !== undefined && config["impersonate"] !== null) {
    assertNonEmptyString(config["impersonate"], "impersonate");
  }
  if (config["proxy"] !== undefined && config["proxy"] !== null) {
    assertNonEmptyString(config["proxy"], "proxy");
  }
  if (config["retry"] !== undefined && config["retry"] !== null) {
    validateRetryConfig(config["retry"] as Record<string, unknown>);
  }
}

/**
 * Validates retry configuration fields.
 *
 * @param {Record<string, unknown>} config - The retry config fields to validate.
 * @throws {NLcURLError} If any field value is invalid.
 */
export function validateRetryConfig(config: Record<string, unknown>): void {
  if (config["count"] !== undefined) {
    assertNonNegativeInt(config["count"], "retry.count");
  }
  if (config["delay"] !== undefined) {
    assertPositiveNumber(config["delay"], "retry.delay");
    assertTimerDelay(config["delay"], "retry.delay");
  }
  if (config["jitter"] !== undefined) {
    if (typeof config["jitter"] !== "number" || !Number.isFinite(config["jitter"]) || config["jitter"] < 0) {
      fail("retry.jitter must be a non-negative finite number");
    }
    assertTimerDelay(config["jitter"], "retry.jitter");
  }
  if (config["backoff"] !== undefined) {
    assertEnum(config["backoff"], VALID_BACKOFF, "retry.backoff");
  }
}

/**
 * Validates rate limit configuration fields.
 *
 * @param {Record<string, unknown>} config - The rate limit config fields to validate.
 * @throws {NLcURLError} If maxRequests or windowMs is invalid.
 */
export function validateRateLimitConfig(config: Record<string, unknown>): void {
  assertPositiveNumber(config["maxRequests"], "maxRequests");
  assertPositiveNumber(config["windowMs"], "windowMs");
  if (!Number.isInteger(config["maxRequests"])) {
    fail("maxRequests must be an integer");
  }
}

/**
 * Validates that a URL uses the `ws:` or `wss:` scheme for WebSocket connections.
 *
 * @param {string} url - The URL to validate.
 * @throws {NLcURLError} If the URL is invalid or uses a non-WebSocket scheme.
 */
export function validateWebSocketUrl(url: string): void {
  validateUrl(url, new Set(["ws:", "wss:"]));
}
