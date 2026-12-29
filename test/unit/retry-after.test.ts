/**
 * Unit tests for src/middleware/retry-after.ts
 * Retry-After header parsing per RFC 7231 §7.1.3.
 */
import { describe, it } from "node:test";
import { strict as assert } from "node:assert";
import { parseRetryAfter, getRetryAfterMs } from "../../src/middleware/retry-after.js";

describe("parseRetryAfter", () => {
  it("parses integer delay-seconds", () => {
    assert.equal(parseRetryAfter("120"), 120000);
  });

  it("parses 0 seconds", () => {
    assert.equal(parseRetryAfter("0"), 0);
  });

  it("parses a future HTTP-date", () => {
    const future = new Date(Date.now() + 60000);
    const result = parseRetryAfter(future.toUTCString());
    assert.notEqual(result, undefined);
    assert.ok(result! > 0, "Expected positive delay for future date");
    assert.ok(result! <= 60000 + 2000, "Expected delay close to 60s");
  });

  it("returns 0 for a past HTTP-date", () => {
    const past = new Date(Date.now() - 10000);
    const result = parseRetryAfter(past.toUTCString());
    assert.equal(result, 0);
  });

  it("returns undefined for empty string", () => {
    assert.equal(parseRetryAfter(""), undefined);
  });

  it("returns undefined for unparseable value", () => {
    assert.equal(parseRetryAfter("not-a-date-or-number"), undefined);
  });

  it("returns undefined for a value that is neither a whole number of seconds nor a valid HTTP date", () => {
    for (const value of ["-1", "12.5", "+5", "1e3", "foo 2", "in 5 minutes", "1 hour", "Monkey 5", "wedding 1", "sunset 2099", "Monkeyday, 06 Nov 2099 08:49:37 GMT", "Sat, 31 Feb 2099 08:49:37 GMT", "2099-02-03 junk", "2099-02-03", "Sun, 27 Dec 2099 00:01:99 GMT", "Sun, 27 Dec 2099 24:00:00 GMT", "Sun, 27 Foo 2099 00:01:00 GMT"]) assert.equal(parseRetryAfter(value), undefined, value);
  });

  it("reads the three date formats of RFC 9110 section 5.6.7 as UTC", (t) => {
    const zone = process.env["TZ"];
    process.env["TZ"] = "America/Sao_Paulo";
    t.after(() => {
      if (zone === undefined) delete process.env["TZ"];
      else process.env["TZ"] = zone;
    });
    assert.equal(new Date(2026, 0, 1).getTimezoneOffset(), 180);
    t.mock.timers.enable({ apis: ["Date"], now: Date.UTC(1994, 10, 6, 8, 49, 7) });
    for (const value of ["Sun, 06 Nov 1994 08:49:37 GMT", "Sunday, 06-Nov-94 08:49:37 GMT", "Sun Nov  6 08:49:37 1994"]) assert.equal(parseRetryAfter(value), 30_000, value);
  });

  it("reads a year of two digits as at most 50 years in the future (RFC 9110 section 5.6.7)", (t) => {
    t.mock.timers.enable({ apis: ["Date"], now: Date.UTC(2026, 0, 1) });
    assert.equal(parseRetryAfter("Saturday, 01-Jan-50 00:00:00 GMT"), Date.UTC(2050, 0, 1) - Date.UTC(2026, 0, 1));
    assert.equal(parseRetryAfter("Wednesday, 01-Jan-76 00:00:00 GMT"), Date.UTC(2076, 0, 1) - Date.UTC(2026, 0, 1));
    assert.equal(parseRetryAfter("Thursday, 01-Jan-76 00:00:01 GMT"), 0);
  });

  it("handles whitespace-padded values", () => {
    assert.equal(parseRetryAfter("  60  "), 60000);
  });
});

describe("getRetryAfterMs", () => {
  it("extracts Retry-After from headers object", () => {
    const headers = { "retry-after": "30" };
    assert.equal(getRetryAfterMs(headers), 30000);
  });

  it("returns undefined when header is absent", () => {
    assert.equal(getRetryAfterMs({}), undefined);
    assert.equal(getRetryAfterMs({ "content-type": "text/html" }), undefined);
  });
});
