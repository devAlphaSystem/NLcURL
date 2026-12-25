#!/usr/bin/env node

import * as fs from "node:fs";
import * as process from "node:process";
import { parseArgs, type ParsedArgs } from "./args.js";
import { formatOutput, formatVerboseRequest, printHelp } from "./output.js";
import { request } from "../core/client.js";
import { CookieJar } from "../cookies/jar.js";
import { listProfiles } from "../fingerprints/database.js";
import type { NLcURLRequest, HttpMethod } from "../core/request.js";

async function main(): Promise<void> {
  let args: ParsedArgs;
  try {
    args = parseArgs(process.argv);
  } catch (err) {
    process.stderr.write(`Error: ${(err as Error).message}\n`);
    process.exit(1);
  }

  if (args.help) {
    process.stdout.write(printHelp() + "\n");
    return;
  }

  if (args.version) {
    const pkg = JSON.parse(fs.readFileSync(new URL("../../package.json", import.meta.url), "utf8"));
    process.stdout.write(`nlcurl ${pkg.version}\n`);
    return;
  }

  if (args.listProfiles) {
    const profiles = listProfiles();
    for (const name of profiles) {
      process.stdout.write(name + "\n");
    }
    return;
  }

  if (!args.url) {
    process.stderr.write("Error: No URL specified. Use --help for usage.\n");
    process.exit(1);
  }

  let url = args.url;
  if (!url.startsWith("http://") && !url.startsWith("https://")) {
    url = "https://" + url;
  }

  const headers: Record<string, string> = {};
  for (const [key, value] of args.headers) {
    headers[key] = value;
  }

  if (args.userAgent) {
    headers["user-agent"] = args.userAgent;
  }

  if (args.compressed && !headers["accept-encoding"]) {
    headers["accept-encoding"] = "gzip, deflate, br";
  }

  if (args.cookies) {
    headers["cookie"] = args.cookies;
  }

  const body = args.data ?? undefined;

  if (body !== undefined && !Object.keys(headers).some((key) => key.toLowerCase() === "content-type")) {
    headers["content-type"] = "application/x-www-form-urlencoded";
  }

  const req: NLcURLRequest = {
    url,
    method: args.method as HttpMethod,
    headers: Object.keys(headers).length > 0 ? headers : undefined,
    body,
    impersonate: args.impersonate ?? undefined,
    ja3: args.ja3 ?? undefined,
    akamai: args.akamai ?? undefined,
    stealth: args.stealth || undefined,
    proxy: args.proxy ?? undefined,
    insecure: args.insecure || undefined,
    followRedirects: args.followRedirects,
    maxRedirects: args.maxRedirects,
    timeout: args.timeout,
    httpVersion: (args.httpVersion as "1.1" | "2") ?? undefined,
  };

  if (args.proxyAuth) {
    const colonIdx = args.proxyAuth.indexOf(":");
    if (colonIdx > 0) {
      const user = args.proxyAuth.substring(0, colonIdx);
      const pass = args.proxyAuth.substring(colonIdx + 1);
      req.proxyAuth = [user, pass];
    }
  }

  if (args.verbose) {
    const verboseReq = formatVerboseRequest(req.method ?? "GET", url, headers);
    process.stderr.write(verboseReq + "\n");
  }

  try {
    let cookieJar: CookieJar | undefined;

    if (args.cookieJar) {
      cookieJar = new CookieJar();
      if (fs.existsSync(args.cookieJar)) {
        const content = fs.readFileSync(args.cookieJar, "utf8");
        cookieJar.loadNetscapeString(content);
      }
    }

    if (cookieJar) {
      const jarCookies = cookieJar.getCookieHeader(new URL(url));
      if (jarCookies) {
        req.headers = req.headers ?? {};
        const existing = req.headers["cookie"];
        req.headers["cookie"] = existing ? `${existing}; ${jarCookies}` : jarCookies;
      }
    }

    const response = await request(req);

    if (cookieJar && args.cookieJar) {
      const respUrl = new URL(response.url);
      cookieJar.setCookies(response.headers, respUrl, response.rawHeaders);
      fs.writeFileSync(args.cookieJar, cookieJar.toNetscapeString());
    }

    if (args.output) {
      fs.writeFileSync(args.output, response.rawBody);
      if (!args.silent) {
        process.stderr.write(`Written to ${args.output}\n`);
      }
    } else {
      process.stdout.write(formatOutput(response, args));
    }

    if (!response.ok && !args.silent) {
      process.exit(22);
    }
  } catch (err) {
    if (!args.silent || args.showError) {
      const message = err instanceof Error ? err.message : String(err);
      process.stderr.write(`nlcurl: ${message}\n`);
    }
    process.exit(1);
  }
}

void main();
