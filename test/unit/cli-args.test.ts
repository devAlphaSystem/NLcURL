import { describe, it } from "node:test";
import { strict as assert } from "node:assert";
import { parseArgs, type ParsedArgs, withDefaultScheme } from "../../src/cli/args.js";

const URL_ = "http://127.0.0.1/";
const parse = (...args: string[]) => parseArgs(["node", "nlcurl", ...args]);

describe("CLI joined short flags", () => {
  const cases: Array<[string[], Partial<ParsedArgs>]> = [
    [["-XPOST"], { method: "POST" }],
    [["-kv"], { insecure: true, verbose: true }],
    [["-si"], { silent: true, include: true }],
    [["-HX-Z: 1"], { headers: [["X-Z", "1"]] }],
    [["-ofile"], { output: "file" }],
    [["-sXPUT"], { silent: true, method: "PUT" }],
    [["-kH", "X-Z: 1"], { insecure: true, headers: [["X-Z", "1"]] }],
    [["-da=1", "-d", "b=2"], { data: "a=1&b=2", method: "POST" }],
    [["-o-I"], { output: "-I", head: false }],
    [["-sSL"], { silent: true, showError: true, followRedirects: true }],
    [["--show-error"], { silent: false, showError: true }],
  ];
  for (const [args, expected] of cases) {
    it(args.join(" "), () => {
      const result = parse(...args, URL_);
      assert.deepEqual(Object.fromEntries(Object.keys(expected).map((key) => [key, result[key as keyof ParsedArgs]])), expected);
      assert.equal(result.url, URL_);
    });
  }
});

describe("CLI arguments that are not flags", () => {
  it("reads everything after -- as the URL", () => {
    assert.equal(parse("-k", "--", "-host").url, "-host");
  });

  it("ignores an empty argument", () => {
    assert.equal(parse("", URL_).url, URL_);
  });

  it("refuses a second URL", () => {
    const message = "Too many arguments. Give one URL, and put values that contain spaces in quotes.";
    assert.throws(() => parse(URL_, URL_), { message });
    assert.throws(() => parse("--", URL_, URL_), { message });
  });
});

describe("CLI flags that are refused", () => {
  for (const [args, message] of [
    [["--nosuchflag"], "Unknown flag --nosuchflag. Use --help for usage."],
    [["--nosuchflag=secret"], "Unknown flag --nosuchflag. Use --help for usage."],
    [["--connect-timeout", "5"], "Unknown flag --connect-timeout. Use --help for usage."],
    [["-kZ"], "Unknown flag -Z. Use --help for usage."],
    [["-uname:secret"], "Unknown flag -u. Use --help for usage."],
    [["-user:pass-word"], "Unknown flag -u. Use --help for usage."],
    [["-k-"], "Unknown flag -. Use --help for usage."],
    [["-"], "Unknown flag -. Use --help for usage."],
    [["--silent=1"], "Flag --silent does not take a value. Use --silent alone."],
  ] as const) {
    it(args.join(" "), () => {
      assert.throws(() => parse(...args, URL_), { message });
    });
  }

  it("refuses a flag without its value", () => {
    const message = "Flag -X requires a value";
    assert.throws(() => parse(URL_, "-X"), { message });
    assert.throws(() => parse(URL_, "-kX"), { message });
  });
});

describe("withDefaultScheme", () => {
  for (const url of ["host.test", "host.test/path?a=b:c", "host.test:8080", "localhost:8080/path", "127.0.0.1:80?q", "[::1]:8080/", "[::1]"]) {
    it(`puts https:// before ${url}`, () => assert.equal(withDefaultScheme(url), `https://${url}`));
  }
  for (const url of ["http://host.test/", "HTTP://host.test/", "HTTPS://host.test/", "ftp://host.test/", "FTP://host.test/", "file:///a", "mailto:a@host.test", "f\ttp://host.test/", "1ftp://host.test/"]) {
    it(`does not change ${JSON.stringify(url)}`, () => assert.equal(withDefaultScheme(url), url));
  }
});
