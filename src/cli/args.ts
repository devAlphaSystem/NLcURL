/**
 * Parsed CLI argument structure produced by `parseArgs`.
 */
export interface ParsedArgs {
  url: string;
  method: string;
  headers: Array<[string, string]>;
  data: string | null;
  output: string | null;
  impersonate: string | null;
  ja3: string | null;
  akamai: string | null;
  stealth: boolean;
  proxy: string | null;
  proxyAuth: string | null;
  insecure: boolean;
  followRedirects: boolean;
  maxRedirects: number;
  timeout: number;
  httpVersion: string | null;
  verbose: boolean;
  silent: boolean;
  showError: boolean;
  compressed: boolean;
  head: boolean;
  include: boolean;
  listProfiles: boolean;
  help: boolean;
  version: boolean;
  cookies: string | null;
  cookieJar: string | null;
  userAgent: string | null;
}

const DEFAULTS: ParsedArgs = {
  url: "",
  method: "GET",
  headers: [],
  data: null,
  output: null,
  impersonate: null,
  ja3: null,
  akamai: null,
  stealth: false,
  proxy: null,
  proxyAuth: null,
  insecure: false,
  followRedirects: true,
  maxRedirects: 20,
  timeout: 30000,
  httpVersion: null,
  verbose: false,
  silent: false,
  showError: false,
  compressed: false,
  head: false,
  include: false,
  listProfiles: false,
  help: false,
  version: false,
  cookies: null,
  cookieJar: null,
  userAgent: null,
};

/** Short flags that take a value. */
const SHORT_VALUE_FLAGS = "XHdAoxUmbc";

/**
 * Parses a process.argv-style argument array into a structured ParsedArgs object.
 *
 * @param {string[]} argv - The raw argument array (typically `process.argv`).
 * @returns {ParsedArgs} The parsed CLI arguments with defaults applied.
 * @throws {Error} If a flag is unknown, a value is missing or not expected, or there is more than one URL.
 */
export function parseArgs(argv: string[]): ParsedArgs {
  const result: ParsedArgs = { ...DEFAULTS, headers: [] };
  const args = argv.slice(2);
  let i = 0;

  while (i < args.length) {
    const arg = args[i]!;

    if (arg.startsWith("--") && arg.includes("=")) {
      const eqIdx = arg.indexOf("=");
      const flag = arg.substring(0, eqIdx);
      const value = arg.substring(eqIdx + 1);
      processLongFlag(flag, value, result);
      i++;
      continue;
    }

    if (arg === "--") {
      for (const url of args.slice(i + 1)) setUrl(result, url);
      break;
    }

    if (arg.length > 2 && arg.startsWith("-") && !arg.startsWith("--")) {
      args.splice(i, 1, ...splitShortFlags(arg));
      continue;
    }

    switch (arg) {
      case "-X":
      case "--request":
        result.method = requireNext(args, ++i, arg).toUpperCase();
        break;

      case "-H":
      case "--header": {
        const raw = requireNext(args, ++i, arg);
        const colonIdx = raw.indexOf(":");
        if (colonIdx > 0) {
          result.headers.push([raw.substring(0, colonIdx).trim(), raw.substring(colonIdx + 1).trim()]);
        }
        break;
      }

      case "-d":
      case "--data":
      case "--data-ascii":
      case "--data-raw":
        appendData(result, requireNext(args, ++i, arg));
        break;

      case "-A":
      case "--user-agent":
        result.userAgent = requireNext(args, ++i, arg);
        break;

      case "-o":
      case "--output":
        result.output = requireNext(args, ++i, arg);
        break;

      case "-I":
      case "--head":
        result.head = true;
        result.method = "HEAD";
        break;

      case "-i":
      case "--include":
        result.include = true;
        break;

      case "-v":
      case "--verbose":
        result.verbose = true;
        break;

      case "-s":
      case "--silent":
        result.silent = true;
        break;

      case "-S":
      case "--show-error":
        result.showError = true;
        break;

      case "--compressed":
        result.compressed = true;
        break;

      case "--impersonate":
        result.impersonate = requireNext(args, ++i, arg);
        break;

      case "--ja3":
        result.ja3 = requireNext(args, ++i, arg);
        break;

      case "--akamai":
        result.akamai = requireNext(args, ++i, arg);
        break;

      case "--stealth":
        result.stealth = true;
        break;

      case "--list-profiles":
        result.listProfiles = true;
        break;

      case "-x":
      case "--proxy":
        result.proxy = requireNext(args, ++i, arg);
        break;

      case "-U":
      case "--proxy-user":
        result.proxyAuth = requireNext(args, ++i, arg);
        break;

      case "-k":
      case "--insecure":
        result.insecure = true;
        break;

      case "-L":
      case "--location":
        result.followRedirects = true;
        break;

      case "--no-location":
        result.followRedirects = false;
        break;

      case "--max-redirs":
        result.maxRedirects = parseInt(requireNext(args, ++i, arg), 10);
        break;

      case "-m":
      case "--max-time":
        result.timeout = Math.round(parseFloat(requireNext(args, ++i, arg)) * 1000);
        break;

      case "--http1.1":
        result.httpVersion = "1.1";
        break;

      case "--http2":
        result.httpVersion = "2";
        break;

      case "-b":
      case "--cookie":
        result.cookies = requireNext(args, ++i, arg);
        break;

      case "-c":
      case "--cookie-jar":
        result.cookieJar = requireNext(args, ++i, arg);
        break;

      case "-h":
      case "--help":
        result.help = true;
        break;

      case "-V":
      case "--version":
        result.version = true;
        break;

      default:
        if (arg.startsWith("-")) throw new Error(`Unknown flag ${arg}. Use --help for usage.`);
        setUrl(result, arg);
        break;
    }

    i++;
  }

  return result;
}

function requireNext(args: string[], idx: number, flag: string): string {
  if (idx >= args.length) {
    throw new Error(`Flag ${flag} requires a value`);
  }
  return args[idx]!;
}

/** Splits joined short flags as curl does: `-kv` is `-k -v`, and `-XPOST` is `-X POST`. */
function splitShortFlags(arg: string): string[] {
  const parts: string[] = [];
  for (let i = 1; i < arg.length; i++) {
    const letter = arg[i]!;
    if (letter === "-") {
      parts.push("-");
      break;
    }
    parts.push(`-${letter}`);
    if (SHORT_VALUE_FLAGS.includes(letter)) {
      const value = arg.substring(i + 1);
      if (value) parts.push(value);
      break;
    }
  }
  return parts;
}

function setUrl(result: ParsedArgs, value: string): void {
  if (!value) return;
  if (result.url) {
    throw new Error("Too many arguments. Give one URL, and put values that contain spaces in quotes.");
  }
  result.url = value;
}

function appendData(result: ParsedArgs, value: string): void {
  result.data = result.data ? `${result.data}&${value}` : value;
  if (result.method === "GET") result.method = "POST";
}

function processLongFlag(flag: string, value: string, result: ParsedArgs): void {
  switch (flag) {
    case "--impersonate":
      result.impersonate = value;
      break;
    case "--ja3":
      result.ja3 = value;
      break;
    case "--akamai":
      result.akamai = value;
      break;
    case "--proxy":
      result.proxy = value;
      break;
    case "--proxy-user":
      result.proxyAuth = value;
      break;
    case "--max-redirs":
      result.maxRedirects = parseInt(value, 10);
      break;
    case "--max-time":
      result.timeout = Math.round(parseFloat(value) * 1000);
      break;
    case "--output":
      result.output = value;
      break;
    case "--request":
      result.method = value.toUpperCase();
      break;
    case "--user-agent":
      result.userAgent = value;
      break;
    case "--cookie":
      result.cookies = value;
      break;
    case "--cookie-jar":
      result.cookieJar = value;
      break;
    case "--header": {
      const colonIdx = value.indexOf(":");
      if (colonIdx > 0) {
        result.headers.push([value.substring(0, colonIdx).trim(), value.substring(colonIdx + 1).trim()]);
      }
      break;
    }
    case "--data":
    case "--data-ascii":
    case "--data-raw":
      appendData(result, value);
      break;
    default:
      parseArgs(["", "", flag]);
      throw new Error(`Flag ${flag} does not take a value. Use ${flag} alone.`);
  }
}

/**
 * Put `https://` before a URL that starts with a host, with or without a port. Every other URL keeps its own scheme.
 *
 * @param {string} url - URL from the command line.
 * @returns {string} URL with a scheme. The scheme may be one that requests do not support.
 */
export function withDefaultScheme(url: string): string {
  return /^(?:\[[^\]]*\]|[^:/?#]*)(?::\d+)?(?:[/?#]|$)/.test(url) ? `https://${url}` : url;
}
