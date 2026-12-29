/**
 * Unit tests for src/http/h1/parser.ts
 * Expected values derived from RFC 9112 section 6.3 (message body length) and section 7.1 (chunked coding).
 * Limits: 256 KB for the status line, headers and trailers together, 128 MB for a buffered body.
 */
import { describe, it } from "node:test";
import { strict as assert } from "node:assert";
import { HttpResponseParser } from "../../src/http/h1/parser.js";

const HEADER_LIMIT_ERROR = /Header section too large/;
const BODY_LIMIT_ERROR = /Response body exceeds maximum size/;

describe("HttpResponseParser status rules", () => {
  for (const status of ["204 No Content", "304 Not Modified"]) {
    for (const framing of ["Content-Length: 5", "Transfer-Encoding: chunked"]) {
      it(`completes ${status} with ${framing} without a body`, () => {
        const parser = new HttpResponseParser("GET");
        assert.equal(parser.feed(Buffer.from(`HTTP/1.1 ${status}\r\n${framing}\r\n\r\n`)), true);
        assert.equal(parser.getResult().body.length, 0);
      });
    }
  }

  for (const method of ["GET", "HEAD"]) {
    it(`skips informational responses for ${method}`, () => {
      const parser = new HttpResponseParser(method);
      assert.equal(parser.feed(Buffer.from("HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n")), false);
      assert.equal(parser.feed(Buffer.from("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")), true);
      assert.equal(parser.getResult().statusCode, 200);
    });
  }
});

describe("HttpResponseParser folded header lines", () => {
  it("continue the last value of a repeated field, and keep the earlier values", () => {
    const parser = new HttpResponseParser("GET");
    parser.feed(Buffer.from("HTTP/1.1 200 OK\r\nX-A: one\r\nX-A: two\r\n folded\r\nX-B: three\r\n\tfolded\r\nContent-Length: 0\r\n\r\n"));
    const { headers, rawHeaders } = parser.getResult();
    assert.deepEqual([headers.get("x-a"), headers.get("x-b")], ["one, two folded", "three folded"]);
    assert.deepEqual(rawHeaders.slice(0, 3), [
      ["X-A", "one"],
      ["X-A", "two folded"],
      ["X-B", "three folded"],
    ]);
  });
});

describe("HttpResponseParser chunked trailers", () => {
  const response = Buffer.from("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nx-t: 1\r\netag: 2\r\n\r\n");

  for (const streamed of [false, true]) {
    it(`parses a ${streamed ? "streamed" : "buffered"} response split at any byte`, () => {
      for (let split = 1; split < response.length; split++) {
        const parser = new HttpResponseParser("GET");
        const chunks: Buffer[] = [];
        if (streamed) parser.onBodyChunk = (chunk) => chunks.push(chunk);

        assert.equal(parser.feed(response.subarray(0, split)), false, `split at ${split}`);
        assert.equal(parser.feed(response.subarray(split)), true, `split at ${split}`);

        const result = parser.getResult();
        const body = streamed ? Buffer.concat(chunks) : result.body;
        assert.equal(body.toString(), "hello", `split at ${split}`);
        assert.equal(result.headers.get("etag"), "2", `split at ${split}`);
      }
    });
  }

  it("refuses a chunk size that is too large to count, also when the body is streamed", () => {
    for (const size of ["20000000000001", "f".repeat(300)]) {
      const parser = new HttpResponseParser("GET");
      parser.onBodyChunk = () => assert.fail("no data must be passed on");
      assert.throws(() => parser.feed(Buffer.from(`HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n${size}\r\ndata`)), /Invalid chunk size/);
    }
  });

  it("passes on the data of a chunk before the chunk is complete", () => {
    const parser = new HttpResponseParser("GET");
    const chunks: string[] = [];
    parser.onBodyChunk = (chunk) => chunks.push(chunk.toString());
    parser.feed(Buffer.from("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\nhello"));
    assert.deepEqual(chunks, ["hello"]);
    assert.equal(parser.feed(Buffer.from("world\r\n0\r\n\r\n")), true);
    assert.deepEqual(chunks, ["hello", "world"]);
  });

  it("reports parsed headers when the first read ends inside the trailers", () => {
    const parser = new HttpResponseParser("GET");
    parser.feed(response.subarray(0, response.indexOf("etag")));
    assert.equal(parser.headersParsed, true);
  });
});

describe("HttpResponseParser size limits", () => {
  it("refuses many short header lines over the limit", () => {
    const parser = new HttpResponseParser("GET");
    const lines = `x-a: ${"a".repeat(993)}\r\n`.repeat(400);
    assert.throws(() => parser.feed(Buffer.from(`HTTP/1.1 200 OK\r\n${lines}\r\n`)), HEADER_LIMIT_ERROR);
  });

  it("refuses one complete header line over the limit", () => {
    const parser = new HttpResponseParser("GET");
    assert.throws(() => parser.feed(Buffer.from(`HTTP/1.1 200 OK\r\nx-a: ${"a".repeat(300000)}\r\n\r\n`)), HEADER_LIMIT_ERROR);
  });

  it("refuses trailers that exceed the limit together with the headers", () => {
    const parser = new HttpResponseParser("GET");
    const half = "a".repeat(150000);
    assert.equal(parser.feed(Buffer.from(`HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nx-a: ${half}\r\n\r\n0\r\n`)), false);
    assert.throws(() => parser.feed(Buffer.from(`x-b: ${half}\r\n\r\n`)), HEADER_LIMIT_ERROR);
  });

  const oversized = Buffer.from("HTTP/1.1 200 OK\r\nContent-Length: 134217729\r\n\r\n");

  it("refuses a buffered body whose Content-Length is over the limit", () => {
    const parser = new HttpResponseParser("GET");
    assert.throws(() => parser.feed(oversized), BODY_LIMIT_ERROR);
  });

  it("accepts the same Content-Length for HEAD", () => {
    const parser = new HttpResponseParser("HEAD");
    assert.equal(parser.feed(oversized), true);
  });

  it("accepts the same Content-Length for a streamed body", () => {
    const parser = new HttpResponseParser("GET");
    parser.onBodyChunk = () => {};
    assert.equal(parser.feed(oversized), false);
    assert.equal(parser.headersParsed, true);
  });

  const mebibyte = Buffer.alloc(1024 * 1024);
  for (const [name, head, part, end] of [
    ["a chunked body", "Transfer-Encoding: chunked\r\n", Buffer.concat([Buffer.from("100000\r\n"), mebibyte, Buffer.from("\r\n")]), "0\r\n\r\n"],
    ["one chunk", `Transfer-Encoding: chunked\r\n\r\n${(129 * mebibyte.length).toString(16)}`, mebibyte, "\r\n0\r\n\r\n"],
    ["a body that ends with the connection", "", mebibyte, ""],
  ] as const) {
    /** Feed 129 MiB of body. */
    const feedBody = (parser: HttpResponseParser) => {
      parser.feed(Buffer.from(`HTTP/1.1 200 OK\r\n${head}\r\n`));
      for (let i = 0; i < 129; i++) parser.feed(part);
      if (end) parser.feed(Buffer.from(end));
      else parser.connectionClosed();
    };

    it(`refuses ${name} over the limit when it is buffered`, () => {
      assert.throws(() => feedBody(new HttpResponseParser("GET")), BODY_LIMIT_ERROR);
    });

    it(`passes on ${name} over the limit when it is streamed`, () => {
      const parser = new HttpResponseParser("GET");
      let received = 0;
      parser.onBodyChunk = (chunk) => (received += chunk.length);
      feedBody(parser);
      assert.deepEqual([parser.isComplete, received], [true, 129 * mebibyte.length]);
    });
  }
});
