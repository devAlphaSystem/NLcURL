/**
 * Unit tests for src/http/h1/client.ts
 * A request must settle when its socket is destroyed locally, which emits "close" without "end" or "error".
 */
import { describe, it, type TestContext } from "node:test";
import { strict as assert } from "node:assert";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import * as net from "node:net";
import { spawnSync } from "node:child_process";
import { Duplex, type Readable } from "node:stream";
import { brotliCompressSync, gzipSync } from "node:zlib";
import { sendH1Request, sendH1StreamingRequest } from "../../src/http/h1/client.js";
import type { NLcURLRequest } from "../../src/core/request.js";

const CLOSED_ERROR = { name: "HTTPError", message: "Connection closed before response complete" };
const request = { url: "http://127.0.0.1/" };

/** Connect to a server that calls `onRequest` when the request arrives. Both close after the test, also when it times out. */
async function connect(t: TestContext, onRequest: (peer: net.Socket) => void): Promise<net.Socket> {
  const peers: net.Socket[] = [];
  const server = net.createServer((peer) => {
    peers.push(peer);
    peer.on("error", () => {});
    peer.once("data", () => onRequest(peer));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const socket = net.connect((server.address() as net.AddressInfo).port, "127.0.0.1");
  t.after(() => {
    socket.destroy();
    for (const peer of peers) peer.destroy();
    server.close();
  });
  await once(socket, "connect");
  return socket;
}

describe("HTTP/1.1 client when the connection closes", () => {
  for (const [name, send] of [
    ["buffered", sendH1Request],
    ["streamed", sendH1StreamingRequest],
  ] as const) {
    it(`rejects a ${name} request that has no response`, { timeout: 2000 }, async (t) => {
      const socket = await connect(t, () => socket.destroy());
      await assert.rejects(send(socket, request), CLOSED_ERROR);
    });

    it(`rejects a ${name} request whose socket closes before the write callback`, { timeout: 2000 }, async (t) => {
      const socket = await connect(t, () => {});
      const write = socket.write.bind(socket);
      socket.write = ((data: Buffer, callback: () => void) =>
        write(data, () => {
          socket.once("close", callback);
          socket.destroy();
        })) as typeof socket.write;
      await assert.rejects(send(socket, request), CLOSED_ERROR);
    });

    it(`rejects a ${name} request on a socket that has already failed`, { timeout: 2000 }, async (t) => {
      const socket = await connect(t, () => {});
      socket.on("error", () => {});
      socket.destroy(new Error("TLS alert: level=2 desc=80"));
      await assert.rejects(send(socket, request), { name: "HTTPError", message: "TLS alert: level=2 desc=80" });
    });

    it(`resolves a ${name} body that the server ends by closing`, { timeout: 2000 }, async (t) => {
      const socket = await connect(t, (peer) => peer.end("HTTP/1.1 200 OK\r\n\r\nhello"));
      const response = await send(socket, request);
      let body = response.rawBody;
      if (response.body) for await (const chunk of response.body) body = Buffer.concat([body, chunk]);
      assert.equal(body.toString(), "hello");
    });
  }

  const text = Buffer.from("hello ".repeat(1000));
  for (const [encoding, start] of [
    ["identity", text],
    ["gzip", gzipSync(text).subarray(0, 30)],
    ["gzip, br", brotliCompressSync(gzipSync(text)).subarray(0, 30)],
  ] as const) {
    it(`ends an open ${encoding} body with an error`, { timeout: 2000 }, async (t) => {
      const socket = await connect(t, (peer) => {
        peer.write(`HTTP/1.1 200 OK\r\nContent-Encoding: ${encoding}\r\nContent-Length: 100000\r\n\r\n`);
        peer.write(start);
      });
      const response = await sendH1StreamingRequest(socket, request);
      const failed = once(response.body!, "error");
      response.body!.resume();
      setTimeout(() => socket.destroy(), 20);
      const [error] = await failed;
      assert.deepEqual({ name: error.name, message: error.message }, CLOSED_ERROR);
    });

    it(`fails a reader that attaches after an open ${encoding} body was closed`, { timeout: 2000 }, async (t) => {
      const socket = await connect(t, (peer) => {
        peer.write(`HTTP/1.1 200 OK\r\nContent-Encoding: ${encoding}\r\nContent-Length: 100000\r\n\r\n`);
        peer.write(start);
      });
      const response = await sendH1StreamingRequest(socket, request);
      const closed = new Promise((resolve) => response.body!.once("close", resolve));
      socket.destroy();
      await closed;
      await assert.rejects(response.body!.toArray(), CLOSED_ERROR);
      const [error] = await once(response.body!, "error");
      assert.equal(error.message, CLOSED_ERROR.message);
    });

    it(`fails a reader of an open ${encoding} body that fails together with its headers`, { timeout: 2000 }, async () => {
      const connection = new Duplex({ read() {}, write: (_chunk, _encoding, callback) => callback() });
      connection.on("error", () => {});
      const sent = sendH1StreamingRequest(connection, request);
      setTimeout(() => {
        connection.push(`HTTP/1.1 200 OK\r\nContent-Encoding: ${encoding}\r\nContent-Length: 100000\r\n\r\n`);
        connection.push(start);
        connection.destroy(new Error("TLS alert"));
      }, 10);
      const { body } = await sent;
      const [error] = await once(body!, "error");
      assert.equal(error.message, "TLS alert");
      await assert.rejects(body!.toArray(), { message: "TLS alert" });
    });
  }

  for (const [name, head, start] of [
    ["is shorter than its Content-Length", "Content-Length: 50000", "partial"],
    ["has no last chunk", "Transfer-Encoding: chunked", "7\r\npartial\r\n"],
  ] as const) {
    it(`fails a streamed body that ${name}`, { timeout: 2000 }, async (t) => {
      const socket = await connect(t, (peer) => peer.end(`HTTP/1.1 200 OK\r\n${head}\r\n\r\n${start}`));
      const { body } = await sendH1StreamingRequest(socket, request);
      await assert.rejects(body!.toArray(), CLOSED_ERROR);
    });
  }

  it("keeps the process alive when nobody listens to a body that fails", { timeout: 10_000 }, () => {
    const code = String.raw`
      import * as net from "node:net";
      import { once } from "node:events";
      import { sendH1StreamingRequest } from ${JSON.stringify(new URL("../../src/http/h1/client.ts", import.meta.url).href)};
      let head;
      const server = net.createServer((peer) => {
        peer.on("error", () => {});
        peer.once("data", () => peer.write(head));
      });
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      const send = async (text) => {
        head = text;
        const socket = net.connect(server.address().port, "127.0.0.1");
        try {
          console.log(String((await sendH1StreamingRequest(socket, { url: "http://127.0.0.1/" })).status));
        } catch (error) {
          console.log(error.message);
        }
        socket.destroy();
        await new Promise((resolve) => setTimeout(resolve, 50));
      };
      for (const encoding of ["identity", "gzip", "gzip, br", Array(6).fill("gzip").join(", ")]) {
        await send("HTTP/1.1 200 OK\r\nContent-Encoding: " + encoding + "\r\nContent-Length: 9\r\n\r\n");
      }
      await send("HTTP/1.1 200 OK\r\nx: " + "a".repeat(300000) + "\r\n\r\n");
      process.exit();
    `;
    const child = spawnSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", code], { timeout: 8000, encoding: "utf8" });
    assert.equal(child.status, 0, child.stderr);
    assert.deepEqual(child.stdout.trim().split("\n"), ["200", "200", "200", "Content-Encoding exceeds maximum layer count (6 > 5)", "Header section too large"]);
  });
});

describe("HTTP/1.1 upload that the server does not read", () => {
  for (const [name, send] of [
    ["buffered", sendH1Request],
    ["streamed", sendH1StreamingRequest],
  ] as const) {
    it(`ends with the timeout or the signal of a ${name} request`, { timeout: 2000 }, async () => {
      const stalled = () => new Duplex({ read() {}, write() {} });
      await assert.rejects(send(stalled(), { ...request, timeout: 20 }), { name: "TimeoutError" });
      await assert.rejects(send(stalled(), { ...request, signal: AbortSignal.timeout(20) }), { name: "AbortError" });
    });
  }
});

describe("HTTP/1.1 streamed body with a timeout", () => {
  /** Send a request whose body takes 200 ms after the headers. */
  async function sendSlow(t: TestContext, timeout: NLcURLRequest["timeout"]): Promise<Buffer> {
    const socket = await connect(t, (peer) => {
      peer.write("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nfirst");
      setTimeout(() => peer.write("-last"), 200);
    });
    const { body } = await sendH1StreamingRequest(socket, { ...request, timeout });
    return Buffer.concat(await body!.toArray());
  }

  it("does not count the body for timeout.response", { timeout: 2000 }, async (t) => {
    assert.equal((await sendSlow(t, { response: 100 })).toString(), "first-last");
  });

  for (const timeout of [100, { total: 100 }, { response: 1000, total: 100 }]) {
    it(`limits the body with ${JSON.stringify(timeout)}`, { timeout: 2000 }, async (t) => {
      await assert.rejects(sendSlow(t, timeout), { name: "TimeoutError" });
    });
  }
});

describe("HTTP/1.1 streamed body that the server cuts", () => {
  const content = randomBytes(40_000);
  for (const [encoding, part, expected] of [
    ["identity", content.subarray(0, 20_000), 20_000],
    ["gzip", gzipSync(content).subarray(0, 20_000), 19_000],
    ["gzip", gzipSync(content), 40_000],
    ["gzip, br", brotliCompressSync(gzipSync(content)), 40_000],
  ] as const) {
    const name = `${encoding}, ${part.length < 21_000 ? "a part" : "all"} of the data`;
    const response = Buffer.concat([Buffer.from(`HTTP/1.1 200 OK\r\nContent-Encoding: ${encoding}\r\nContent-Length: 90000\r\n\r\n`), part]);

    async function assertBytesThenError(body: Readable): Promise<void> {
      const chunks: Buffer[] = [];
      await assert.rejects(async () => {
        for await (const chunk of body) chunks.push(chunk as Buffer);
      }, CLOSED_ERROR);
      const received = Buffer.concat(chunks);
      assert.ok(received.length >= expected, `${received.length} bytes`);
      assert.ok(received.equals(content.subarray(0, received.length)));
    }

    it(`gives a late reader the bytes and then the error (${name})`, { timeout: 2000 }, async (t) => {
      const socket = await connect(t, (peer) => peer.end(response));
      const { body } = await sendH1StreamingRequest(socket, request);
      await new Promise((resolve) => setTimeout(resolve, 50));
      await assertBytesThenError(body!);
    });

    it(`gives the bytes and then the error when all arrives at once (${name})`, { timeout: 2000 }, async () => {
      const connection = new Duplex({ read() {}, write: (_chunk, _encoding, callback) => callback() });
      const sent = sendH1StreamingRequest(connection, request);
      setTimeout(() => {
        connection.push(response);
        connection.push(null);
      }, 10);
      await assertBytesThenError((await sent).body!);
    });
  }

  it("does not raise an unhandled error when nobody reads the body", { timeout: 2000 }, async (t) => {
    for (const encoding of ["identity", "gzip"]) {
      const socket = await connect(t, (peer) => peer.end(Buffer.concat([Buffer.from(`HTTP/1.1 200 OK\r\nContent-Encoding: ${encoding}\r\nContent-Length: 90000\r\n\r\n`), gzipSync(content).subarray(0, 5000)])));
      assert.equal((await sendH1StreamingRequest(socket, request)).status, 200);
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  });
});

describe("HTTP/1.1 timings.firstByte", () => {
  for (const [name, send] of [
    ["buffered", sendH1Request],
    ["streamed", sendH1StreamingRequest],
  ] as const) {
    it(`ends with the headers of a ${name} response, not with its body`, { timeout: 2000 }, async (t) => {
      t.mock.timers.enable({ apis: ["Date"], now: 0 });
      const connection = new Duplex({ read() {}, write: (_chunk, _encoding, callback) => callback() });
      const sent = send(connection, request);
      for (const [time, data] of [
        [50, "HTTP/1.1 103 Early Hints\r\n\r\n"],
        [100, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nfirst"],
        [500, "-last"],
      ] as const) {
        t.mock.timers.setTime(time);
        connection.push(data);
        await new Promise((resolve) => setImmediate(resolve));
      }
      assert.equal((await sent).timings.firstByte, 100);
    });
  }
});
