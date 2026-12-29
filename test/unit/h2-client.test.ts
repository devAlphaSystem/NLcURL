/**
 * Unit tests for src/http/h2/client.ts
 * The client talks to a local node:http2 server over a plain socket.
 */
import { describe, it, type TestContext } from "node:test";
import { strict as assert } from "node:assert";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import * as http2 from "node:http2";
import * as net from "node:net";
import { Duplex } from "node:stream";
import { brotliCompressSync, gzipSync } from "node:zlib";
import { H2Client } from "../../src/http/h2/client.js";
import { FrameType, Flags, H2_PREFACE, buildRstStreamFrame, buildSettingsFrame, buildWindowUpdateFrame, readFrame, writeFrame, type H2Frame } from "../../src/http/h2/frames.js";
import type { NLcURLRequest } from "../../src/core/request.js";
import type { NLcURLResponse } from "../../src/core/response.js";

/** Start a server with the given stream handler and connect a client to it. Both close after the test, also when it times out. */
async function connect(t: TestContext, onStream: (stream: http2.ServerHttp2Stream, headers: http2.IncomingHttpHeaders) => void): Promise<{ client: H2Client; url: string }> {
  const server = http2.createServer();
  const sockets: net.Socket[] = [];
  server.on("connection", (socket) => sockets.push(socket));
  server.on("sessionError", () => {});
  server.on("session", (session) => {
    session.on("stream", (stream, headers) => {
      stream.on("error", () => {});
      onStream(stream, headers);
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address() as net.AddressInfo;
  const client = new H2Client(net.connect(port, "127.0.0.1"));
  t.after(() => {
    client.destroy();
    for (const socket of sockets) socket.destroy();
    server.close();
  });
  return { client, url: `http://127.0.0.1:${port}/` };
}

async function readBody(response: NLcURLResponse): Promise<Buffer> {
  if (!response.body) return response.rawBody;
  const chunks: Buffer[] = [];
  for await (const chunk of response.body) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks);
}

describe("HTTP/2 compressed responses", () => {
  const content = randomBytes(30_000);
  for (const [encoding, body] of [
    ["gzip", gzipSync(content)],
    ["br", brotliCompressSync(content)],
    ["gzip, br", brotliCompressSync(gzipSync(content))],
  ] as const) {
    it(`streams the exact body for ${encoding}`, { timeout: 2000 }, async (t) => {
      const { client, url } = await connect(t, (stream) => {
        stream.respond({ ":status": 200, "content-encoding": encoding });
        stream.write(body.subarray(0, 10_000));
        setTimeout(() => stream.end(body.subarray(10_000)), 20);
      });
      const response = await client.streamRequest({ url });
      assert.deepEqual(await readBody(response), content);
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
  }

  for (const [name, body, message] of [
    ["corrupt", Buffer.from("not gzip at all"), /incorrect header check/],
    ["truncated", gzipSync(content).subarray(0, 10_000), /unexpected end of file/],
    ["over the limit", gzipSync(Buffer.alloc(5 * 1024 * 1024)), /Decompression bomb detected/],
  ] as const) {
    it(`rejects a gzip body that is ${name}`, { timeout: 2000 }, async (t) => {
      const { client, url } = await connect(t, (stream) => {
        stream.respond({ ":status": 200, "content-encoding": "gzip" });
        stream.end(body);
      });
      await assert.rejects(client.request({ url }), message);
    });
  }

  it("rejects a streamed response with too many encoding layers", { timeout: 2000 }, async (t) => {
    const { client, url } = await connect(t, (stream) => {
      stream.respond({ ":status": 200, "content-encoding": "gzip, gzip, gzip, gzip, gzip, gzip" });
      stream.end("data");
    });
    await assert.rejects(client.streamRequest({ url }), /maximum layer count/);
  });
});

describe("HTTP/2 request bodies", () => {
  const cases: Array<[string, () => Partial<NLcURLRequest>, string]> = [
    ["GET with a body", () => ({ method: "GET", body: "payload" }), "GET payload"],
    ["POST with an empty string", () => ({ method: "POST", body: "" }), "POST "],
    ["PUT with an empty Buffer", () => ({ method: "PUT", body: Buffer.alloc(0) }), "PUT "],
    ["POST with an empty URLSearchParams", () => ({ method: "POST", body: new URLSearchParams() }), "POST "],
  ];

  for (const [name, options, expected] of cases) {
    for (const send of ["request", "streamRequest"] as const) {
      it(`completes ${name} (${send})`, { timeout: 2000 }, async (t) => {
        const { client, url } = await connect(t, (stream, headers) => {
          const chunks: Buffer[] = [];
          stream.on("data", (chunk: Buffer) => chunks.push(chunk));
          stream.on("end", () => {
            stream.respond({ ":status": 200 });
            stream.end(`${headers[":method"]} ${Buffer.concat(chunks).toString()}`);
          });
        });
        const response = await client[send]({ url, ...options() });
        assert.equal((await readBody(response)).toString(), expected);
      });
    }
  }
});

describe("HTTP/2 request headers", () => {
  for (const send of ["request", "streamRequest"] as const) {
    it(`refuses a value above U+00FF and opens no stream (${send})`, { timeout: 2000 }, async (t) => {
      const paths: unknown[] = [];
      const { client, url } = await connect(t, (stream, headers) => {
        paths.push(headers[":path"]);
        stream.respond({ ":status": 200 });
        stream.end();
      });
      await assert.rejects(client[send]({ url: `${url}bad`, headers: { "x-v": "a\u010D\u010Ax-injected: 1" } }), { code: "ERR_VALIDATION", message: 'HTTP header "x-v" contains characters outside Latin-1' });
      assert.equal(client.hasOpenStreams, false);
      await client.request({ url: `${url}good`, headers: { "x-v": "a\u00FF" } });
      assert.deepEqual(paths, ["/good"]);
    });
  }
});

describe("HTTP/2 streamed bodies that cannot be completed", () => {
  const text = Buffer.from("hello ".repeat(1000));
  const failures: Array<[string, (client: H2Client, stream: http2.ServerHttp2Stream) => void, RegExp]> = [
    ["the server resets the stream", (_client, stream) => stream.destroy(new Error("reset")), /stream reset: error code 2/],
    ["the server drops the connection", (_client, stream) => stream.session!.destroy(), /connection closed/],
    ["the client is destroyed", (client) => client.destroy(), /connection destroyed/],
  ];

  for (const [encoding, start] of [
    ["identity", text],
    ["gzip", gzipSync(text).subarray(0, 30)],
    ["gzip, br", brotliCompressSync(gzipSync(text)).subarray(0, 30)],
  ] as const) {
    for (const [name, fail, message] of failures) {
      it(`fails an open ${encoding} body when ${name}`, { timeout: 2000 }, async (t) => {
        let serverStream!: http2.ServerHttp2Stream;
        const { client, url } = await connect(t, (stream) => {
          serverStream = stream;
          stream.respond({ ":status": 200, "content-encoding": encoding });
          stream.write(start);
        });
        const response = await client.streamRequest({ url });
        const closed = new Promise((resolve) => response.body!.once("close", resolve));
        fail(client, serverStream);
        await closed;
        await assert.rejects(response.body!.toArray(), message);
        const [error] = await once(response.body!, "error");
        assert.match(error.message, message);
      });
    }
  }

  for (const [name, onStream, message] of [
    ["is reset", (stream: http2.ServerHttp2Stream) => stream.destroy(new Error("reset")), /stream reset: error code 2/],
    ["times out", () => {}, /timed out/],
  ] as const) {
    it(`rejects a streamed request that ${name} before the headers`, { timeout: 2000 }, async (t) => {
      const { client, url } = await connect(t, onStream);
      await assert.rejects(client.streamRequest({ url, timeout: 200 }), message);
      await new Promise((resolve) => setTimeout(resolve, 20));
    });
  }

  it("reports a reset that arrives together with the headers to a listener", { timeout: 2000 }, async () => {
    const transport = new Duplex({ read() {}, write: (_chunk, _encoding, callback) => callback() });
    const response = new H2Client(transport).streamRequest({ url: "https://example.test/" });
    const headers = writeFrame({ type: FrameType.HEADERS, flags: Flags.END_HEADERS, streamId: 1, payload: Buffer.from([0x88]) });
    transport.push(Buffer.concat([headers, buildRstStreamFrame(1, 2)]));
    const { body } = await response;
    const [error] = await once(body!, "error");
    assert.match(error.message, /stream reset: error code 2/);
  });
});

const URL_ = "https://example.test/";

/** Connect a client to a scripted transport. `sent` holds the frames of the client, and `push` delivers bytes from the server. */
function scripted(t: TestContext): { client: H2Client; transport: Duplex; sent: H2Frame[]; push: (...chunks: Buffer[]) => void } {
  const sent: H2Frame[] = [];
  let input = Buffer.alloc(0);
  let start = H2_PREFACE.length;
  const transport = new Duplex({
    read() {},
    write(chunk: Buffer, _encoding, callback) {
      input = Buffer.concat([input, chunk]);
      let result;
      while (input.length >= start && (result = readFrame(input, start))) {
        sent.push(result.frame);
        input = input.subarray(start + result.bytesRead);
        start = 0;
      }
      callback();
    },
  });
  const client = new H2Client(transport);
  t.after(() => client.destroy());
  return { client, transport, sent, push: (...chunks) => void transport.push(Buffer.concat(chunks)) };
}

const frame = (type: number, flags: number, streamId: number, payload: Buffer | string) => writeFrame({ type, flags, streamId, payload: Buffer.from(payload) });
const headers = (streamId: number, block: number[] | Buffer, flags: number = Flags.END_HEADERS) => frame(FrameType.HEADERS, flags, streamId, Buffer.from(block));
/** Encode a header without Huffman coding. `0x40` adds it to the dynamic table of the connection. */
const field = (name: string, value: string, prefix = 0x00) => Buffer.concat([Buffer.from([prefix, name.length]), Buffer.from(name), Buffer.from([value.length]), Buffer.from(value)]);
const STATUS_200 = 0x88;
const nextTurn = () => new Promise((resolve) => setImmediate(resolve));

describe("HTTP/2 invalid frames", () => {
  for (const [name, bytes] of [
    ["a DATA frame over the size limit", frame(FrameType.DATA, 0, 1, Buffer.alloc(16385))],
    ["a header block with index 0", headers(1, [0x80])],
    ["a short RST_STREAM", frame(FrameType.RST_STREAM, 0, 1, Buffer.alloc(2))],
    ["an empty GOAWAY", frame(FrameType.GOAWAY, 0, 0, "")],
    ["a short GOAWAY", frame(FrameType.GOAWAY, 0, 0, Buffer.alloc(4))],
    ["a short WINDOW_UPDATE", frame(FrameType.WINDOW_UPDATE, 0, 0, Buffer.alloc(1))],
    ["plain HTTP/1.1 text", Buffer.from("HTTP/1.1 400 Bad Request\r\n\r\n")],
  ] as const) {
    it(`rejects the request and closes the connection after ${name}`, { timeout: 2000 }, async (t) => {
      const { client, transport, push } = scripted(t);
      const response = client.request({ url: URL_ });
      push(bytes);
      await assert.rejects(response, { name: "ProtocolError" });
      assert.equal(client.isClosed, true);
      assert.equal(transport.destroyed, true);
    });
  }

  it("fails an open body and closes an idle connection", { timeout: 2000 }, async (t) => {
    const { client, push } = scripted(t);
    const response = client.streamRequest({ url: URL_ });
    push(headers(1, [STATUS_200]));
    const { body } = await response;
    push(frame(FrameType.RST_STREAM, 0, 1, ""));
    await assert.rejects(body!.toArray(), { name: "ProtocolError" });

    const idle = scripted(t);
    idle.client.sendPreface();
    idle.push(headers(1, [0x80]));
    await nextTurn();
    assert.equal(idle.client.isClosed, true);
  });

  it("clears the timer of a stream that it drops", { timeout: 2000 }, async (t) => {
    const set = t.mock.method(globalThis, "setTimeout");
    const clear = t.mock.method(globalThis, "clearTimeout");
    for (const [message, ...frames] of [
      ["DATA frame with PADDED flag but no pad length", headers(1, [STATUS_200]), frame(FrameType.DATA, Flags.PADDED, 1, "")],
      ["DATA pad length exceeds payload", headers(1, [STATUS_200]), frame(FrameType.DATA, Flags.PADDED, 1, Buffer.from([5, 1]))],
      ["Unknown response pseudo-header: :foo", headers(1, [STATUS_200]), headers(1, field(":foo", "a"))],
      ["Duplicate :status pseudo-header", headers(1, [STATUS_200]), headers(1, [STATUS_200, STATUS_200])],
      ["Missing required :status pseudo-header", headers(1, field("x-a", "1"))],
    ] as const) {
      const { client, push } = scripted(t);
      const body = client.streamRequest({ url: URL_, timeout: 1000 }).then((response) => response.body!.toArray());
      push(...frames);
      await assert.rejects(body, { name: "ProtocolError", message });
      const timer = set.mock.calls.at(-1)!.result;
      assert.ok(
        clear.mock.calls.some((call) => call.arguments[0] === timer),
        message,
      );
    }
  });
});

describe("HTTP/2 uploads and send windows", () => {
  const dataLength = (sent: H2Frame[], streamId: number) => sent.filter((f) => f.type === FrameType.DATA && f.streamId === streamId).reduce((sum, f) => sum + f.payload.length, 0);

  it("sends all waiting data after one large window update", { timeout: 2000 }, async (t) => {
    const { client, sent, push } = scripted(t);
    void client.request({ url: URL_, method: "POST", body: Buffer.alloc(300_000) }).catch(() => {});
    assert.equal(dataLength(sent, 1), 65_535);
    push(buildWindowUpdateFrame(0, 1 << 24), buildWindowUpdateFrame(1, 1 << 24));
    await nextTurn();
    assert.equal(dataLength(sent, 1), 300_000);
    assert.equal(sent.at(-1)!.flags, Flags.END_STREAM);
  });

  it("resumes when only SETTINGS raise the window", { timeout: 2000 }, async (t) => {
    const { client, sent, push } = scripted(t);
    client.sendPreface();
    push(buildSettingsFrame([{ id: 4, value: 1000 }]));
    await nextTurn();
    for (const _ of [1, 2]) void client.request({ url: URL_, method: "POST", body: Buffer.alloc(20_000) }).catch(() => {});
    push(buildSettingsFrame([{ id: 4, value: 500 }]), buildWindowUpdateFrame(1, 200));
    await nextTurn();
    assert.deepEqual([dataLength(sent, 1), dataLength(sent, 3)], [1000, 1000]);
    push(buildSettingsFrame([{ id: 4, value: 1 << 20 }]));
    await nextTurn();
    assert.deepEqual([dataLength(sent, 1), dataLength(sent, 3)], [20_000, 20_000]);
  });

  it("resumes after SETTINGS alone on a server that enforces the window", { timeout: 2000 }, async (t) => {
    const { client, url } = await connect(t, (stream, headers) => {
      if (headers[":method"] === "GET") {
        stream.session!.settings({ initialWindowSize: 1000 }, () => stream.end("ready"));
        return;
      }
      stream.session!.settings({ initialWindowSize: 1 << 20 }, () => {
        let length = 0;
        stream.on("data", (chunk: Buffer) => (length += chunk.length));
        stream.on("end", () => stream.end(String(length)));
      });
    });
    await client.request({ url });
    const response = await client.request({ url, method: "POST", body: Buffer.alloc(30_000) });
    assert.equal(response.text(), "30000");
  });
});

describe("HTTP/2 informational responses", () => {
  for (const send of ["request", "streamRequest"] as const) {
    it(`returns the final response after a 100 and a 103 (${send})`, { timeout: 2000 }, async (t) => {
      const { client, url } = await connect(t, (stream) => {
        stream.additionalHeaders({ ":status": 100 });
        stream.additionalHeaders({ ":status": 103, link: "</style.css>", "x-early": "1" });
        setTimeout(() => {
          stream.respond({ ":status": 200, "x-final": "1" });
          stream.end("done");
        }, 20);
      });
      const response = await client[send]({ url });
      assert.deepEqual([response.status, response.headers["x-final"], response.headers["x-early"], response.headers["link"]], [200, "1", undefined, undefined]);
      assert.equal(
        response.rawHeaders.some(([name]) => name === "link"),
        false,
      );
      assert.equal((await readBody(response)).toString(), "done");
    });
  }
});

describe("HTTP/2 streamed body with a timeout", () => {
  const startBody = (stream: http2.ServerHttp2Stream) => {
    stream.respond({ ":status": 200 });
    stream.write("first");
  };

  for (const timeout of [100, { total: 100 }]) {
    it(`fails a stalled body with ${JSON.stringify(timeout)} and cancels the stream`, { timeout: 2000 }, async (t) => {
      const cancelled: number[] = [];
      let visits = 0;
      const { client, url } = await connect(t, (stream) => {
        if (visits++ > 0) return stream.end("next");
        stream.on("close", () => cancelled.push(stream.rstCode));
        startBody(stream);
      });
      const response = await client.streamRequest({ url, timeout });
      await assert.rejects(readBody(response), { name: "TimeoutError" });
      assert.equal(client.hasOpenStreams, false);
      assert.equal((await client.request({ url })).text(), "next");
      assert.deepEqual(cancelled, [http2.constants.NGHTTP2_CANCEL]);
    });
  }

  it("does not count the body for timeout.response", { timeout: 2000 }, async (t) => {
    const { client, url } = await connect(t, (stream) => {
      startBody(stream);
      setTimeout(() => stream.end("-last"), 200);
    });
    const response = await client.streamRequest({ url, timeout: { response: 100 } });
    assert.equal((await readBody(response)).toString(), "first-last");
  });

  it("keeps the header table in step with frames that arrive after the timeout", { timeout: 2000 }, async (t) => {
    const { client, push } = scripted(t);
    const first = client.streamRequest({ url: URL_, timeout: 50 });
    push(headers(1, [STATUS_200]));
    await assert.rejects((await first).body!.toArray(), { name: "TimeoutError" });
    const second = client.request({ url: URL_ });
    push(headers(1, field("x-a", "1", 0x40), Flags.END_HEADERS | Flags.END_STREAM), headers(3, [STATUS_200, 0xbe], Flags.END_HEADERS | Flags.END_STREAM));
    assert.equal((await second).headers["x-a"], "1");
  });
});

describe("HTTP/2 buffered request with a timeout", () => {
  it("cancels only its own stream when no response arrives", { timeout: 2000 }, async (t) => {
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const { client, sent, push } = scripted(t);
    const first = assert.rejects(client.request({ url: URL_, timeout: 100 }), { name: "TimeoutError", message: "HTTP/2 request timed out" });
    await nextTurn();
    assert.deepEqual(
      sent.filter((f) => f.type === FrameType.HEADERS).map((f) => f.streamId),
      [1],
    );
    t.mock.timers.tick(99);
    assert.equal(client.hasOpenStreams, true);
    t.mock.timers.tick(1);
    await first;
    const second = client.request({ url: URL_ });
    push(headers(3, [STATUS_200], Flags.END_HEADERS | Flags.END_STREAM));
    assert.equal((await second).status, 200);
    assert.deepEqual(
      sent.filter((f) => f.type === FrameType.RST_STREAM).map((f) => [f.streamId, f.payload.toString("hex")]),
      [[1, "00000008"]],
    );
    assert.equal(
      sent.some((f) => f.type === FrameType.GOAWAY),
      false,
    );
  });
});
