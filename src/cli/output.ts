import { isUtf8 } from "node:buffer";
import { NLcURLResponse } from "../core/response.js";
import type { ParsedArgs } from "./args.js";

/**
 * Formats the complete CLI output from a response and parsed arguments.
 * The body bytes are kept unchanged. A text body that does not end with a newline gets one.
 *
 * @param {NLcURLResponse} response - The HTTP response.
 * @param {ParsedArgs} args - The parsed CLI arguments.
 * @returns {Buffer} The formatted output bytes.
 */
export function formatOutput(response: NLcURLResponse, args: ParsedArgs): Buffer {
  const parts: Buffer[] = [];

  if (args.include || args.verbose) {
    parts.push(Buffer.from(formatResponseHeaders(response) + "\n"));
  }

  if (args.head) {
    return Buffer.concat(parts);
  }

  if (parts.length > 0) {
    parts.push(Buffer.from("\n"));
  }

  const body = response.rawBody;
  parts.push(body);

  if (body.length > 0 && body[body.length - 1] !== 0x0a && !isBinary(body)) {
    parts.push(Buffer.from("\n"));
  }

  return Buffer.concat(parts);
}

function isBinary(body: Buffer): boolean {
  return !isUtf8(body) || /[\x00-\x08\x0b\x0e-\x1a\x1c-\x1f]/.test(body.toString("latin1"));
}

/**
 * Formats response status line and headers as a human-readable string.
 *
 * @param {NLcURLResponse} response - The HTTP response.
 * @returns {string} The formatted headers string.
 */
export function formatResponseHeaders(response: NLcURLResponse): string {
  const lines: string[] = [];

  lines.push(`HTTP/${response.httpVersion} ${response.status} ${response.statusText}`);

  for (const [key, value] of Object.entries(response.headers)) {
    lines.push(`${key}: ${value}`);
  }

  return lines.join("\n");
}

/**
 * Formats a verbose request output showing the outgoing method, path, and headers.
 *
 * @param {string} method - The HTTP method.
 * @param {string} url - The full request URL.
 * @param {Record<string, string>} headers - The request headers.
 * @returns {string} The formatted verbose request string.
 */
export function formatVerboseRequest(method: string, url: string, headers: Record<string, string>): string {
  const parsed = new URL(url);
  const lines: string[] = [];

  lines.push(`> ${method} ${parsed.pathname}${parsed.search} HTTP/1.1`);
  lines.push(`> Host: ${parsed.host}`);

  for (const [key, value] of Object.entries(headers)) {
    lines.push(`> ${key}: ${value}`);
  }

  lines.push(">");
  return lines.join("\n");
}

/**
 * Returns the CLI help text describing all available options.
 *
 * @returns {string} The help text.
 */
export function printHelp(): string {
  return `nlcurl -- HTTP client with browser fingerprint impersonation

USAGE:
    nlcurl [OPTIONS] <URL>

    Short flags can be joined: -kv, -XPOST, -ofile.
    Put -- before a URL that starts with a dash.

OPTIONS:
    -X, --request <METHOD>       HTTP method (GET, POST, PUT, DELETE, etc.)
    -H, --header <HEADER>        Add a request header (Name: Value)
    -d, --data <DATA>            Form data, repeated values joined with & (sets method to POST if not specified)
    --data-ascii, --data-raw <DATA>
                                 Same as --data
    -A, --user-agent <AGENT>     Set the User-Agent header
    -o, --output <FILE>          Write response body to file
    -I, --head                   Send HEAD request, show headers only
    -i, --include                Include response headers in output
    -v, --verbose                Verbose output (request and response details)
    -s, --silent                 Suppress progress and error messages
    -S, --show-error             Show the message of a failed request when -s is set
    --compressed                 Request compressed response

IMPERSONATION:
    --impersonate <PROFILE>      Browser profile (e.g. chrome136, firefox138)
    --stealth                    Use stealth TLS engine for full fingerprint control
    --ja3 <FINGERPRINT>          Custom JA3 fingerprint string
    --akamai <FINGERPRINT>       Custom Akamai HTTP/2 fingerprint string
    --list-profiles              List all available browser profiles

CONNECTION:
    -x, --proxy <URL>            Proxy URL (http, https, socks4, socks5)
    -U, --proxy-user <USER:PASS> Proxy authentication
    -k, --insecure               Skip TLS certificate verification
    -L, --location               Follow redirects (default)
    --no-location                Do not follow redirects
    --max-redirs <NUM>           Maximum number of redirects (default: 20)
    -m, --max-time <SECONDS>     Maximum request time in seconds
    --http1.1                    Force HTTP/1.1
    --http2                      Use HTTP/2 if the server supports it, otherwise HTTP/1.1

COOKIES:
    -b, --cookie <DATA>          Send cookies (name=value pairs)
    -c, --cookie-jar <FILE>      Write received cookies to file

META:
    -h, --help                   Show this help message
    -V, --version                Show version

EXAMPLES:
    nlcurl https://httpbin.org/get
    nlcurl --impersonate chrome136 https://tls.browserleaks.com/json
    nlcurl --stealth --impersonate firefox138 https://example.com
    nlcurl -X POST -d '{"key":"value"}' -H "Content-Type: application/json" https://api.example.com
    nlcurl -x socks5://127.0.0.1:1080 --impersonate chrome https://ifconfig.me`;
}
