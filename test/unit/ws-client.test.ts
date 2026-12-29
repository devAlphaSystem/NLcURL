import { describe, it, type TestContext } from "node:test";
import { strict as assert } from "node:assert";
import { execFile } from "node:child_process";
import { once } from "node:events";
import * as http from "node:http";
import * as https from "node:https";
import dns from "node:dns";
import * as net from "node:net";
import type { AddressInfo } from "node:net";
import type { Duplex } from "node:stream";
import * as tls from "node:tls";
import { constants, deflateRawSync } from "node:zlib";
import { WebSocketClient, type WebSocketOptions } from "../../src/ws/client.js";
import { computeAcceptKey } from "../../src/ws/frame.js";
import { createSelfSignedCert } from "../helpers/self-signed.js";

const FIN = 0x80;
const RSV1 = 0x40;
const TEXT = 0x1;
const CONTINUATION = 0x0;

function frame(firstByte: number, payload: Buffer): Buffer {
  return Buffer.concat([Buffer.from([firstByte, payload.length]), payload]);
}

/** Connect with compression negotiated, run `run`, then close the connection from both sides. */
async function withCompressedConnection(run: (client: WebSocketClient, server: Duplex) => Promise<void>): Promise<void> {
  const server = http.createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  let socket: Duplex | undefined;
  try {
    const upgraded = once(server, "upgrade");
    const client = new WebSocketClient(`ws://127.0.0.1:${(server.address() as AddressInfo).port}/`, { compress: true });
    const opened = once(client, "open");
    const [request, serverSocket] = (await upgraded) as [http.IncomingMessage, Duplex];
    socket = serverSocket;
    serverSocket.on("error", () => {});
    serverSocket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${computeAcceptKey(request.headers["sec-websocket-key"]!)}\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n`);
    await opened;

    await run(client, serverSocket);

    const closed = once(client, "close");
    serverSocket.once("data", () => serverSocket.end(frame(FIN | 0x8, Buffer.from([0x03, 0xe8]))));
    client.close();
    await closed;
  } finally {
    socket?.destroy();
    server.close();
  }
}

describe("WebSocketClient fragments with compression negotiated", () => {
  it("delivers an uncompressed fragmented message", { timeout: 2000 }, async () => {
    await withCompressedConnection(async (client, server) => {
      const message = once(client, "message", { signal: AbortSignal.timeout(1000) });
      server.write(Buffer.concat([frame(TEXT, Buffer.from("plain-")), frame(FIN | CONTINUATION, Buffer.from("frag"))]));
      assert.deepEqual(await message, ["plain-frag", false]);
    });
  });

  it("delivers a compressed fragmented message", { timeout: 2000 }, async () => {
    await withCompressedConnection(async (client, server) => {
      const compressed = deflateRawSync("plain-frag", { finishFlush: constants.Z_SYNC_FLUSH }).subarray(0, -4);
      const message = once(client, "message", { signal: AbortSignal.timeout(1000) });
      server.write(Buffer.concat([frame(RSV1 | TEXT, compressed.subarray(0, 4)), frame(FIN | CONTINUATION, compressed.subarray(4))]));
      assert.deepEqual(await message, ["plain-frag", false]);
    });
  });

  it("reports invalid UTF-8 in an uncompressed fragmented message as an error event", { timeout: 2000 }, async () => {
    await withCompressedConnection(async (client, server) => {
      const error = once(client, "error", { signal: AbortSignal.timeout(1000) });
      server.write(Buffer.concat([frame(TEXT, Buffer.from([0xc3])), frame(FIN | CONTINUATION, Buffer.from([0x28]))]));
      assert.ok((await error)[0] instanceof Error);
    });
  });
});

const deflate = (data: string | Buffer) => deflateRawSync(data, { finishFlush: constants.Z_SYNC_FLUSH }).subarray(0, -4);

/** Wait for the close event. Unlike once(), it does not reject when an error event comes first. */
const closeOf = (client: WebSocketClient) => new Promise((resolve) => client.once("close", resolve));

/** Record the events of a client in order. */
function record(client: WebSocketClient): unknown[] {
  const events: unknown[] = [];
  client.on("open", () => events.push("open"));
  client.on("message", (data: string | Buffer) => events.push(data.toString()));
  client.on("error", (err: Error & { code: string }) => events.push(err.code));
  client.on("close", (code: number) => events.push(code));
  return events;
}

/** Connect a client that negotiates compression to a server that sends `data` after the upgrade, and returns its events after "close". */
async function receive(t: TestContext, data: Buffer[], afterwards?: (server: Duplex) => void, opened?: (client: WebSocketClient) => void): Promise<{ client: WebSocketClient; events: unknown[]; closeCode: number | undefined }> {
  const server = http.createServer();
  let closeCode: number | undefined;
  server.on("upgrade", (req, socket: Duplex) => {
    t.after(() => socket.destroy());
    socket.on("error", () => {});
    socket.on("data", (chunk: Buffer) => {
      if (chunk[0] === (FIN | 0x8)) closeCode = Buffer.from([chunk[6]! ^ chunk[2]!, chunk[7]! ^ chunk[3]!]).readUInt16BE();
    });
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: ${computeAcceptKey(req.headers["sec-websocket-key"]!)}\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n`);
    for (const chunk of data) socket.write(chunk);
    afterwards?.(socket);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const client = new WebSocketClient(`ws://127.0.0.1:${(server.address() as AddressInfo).port}/`, { compress: true });
  const events = record(client);
  if (opened) client.once("open", () => opened(client));
  await new Promise((resolve) => client.once("close", resolve));
  await new Promise((resolve) => setTimeout(resolve, 20));
  return { client, events, closeCode };
}

/**
 * Run a client in its own process, because the test runner would catch the exceptions of its listeners.
 * The server sends `data` and ends the connection. Returns the lines that `listeners` print, and the message of each uncaught exception.
 */
async function printedBy(t: TestContext, listeners: string, data: Buffer[]): Promise<string[]> {
  const server = http.createServer().on("upgrade", (req, socket: Duplex) => {
    socket.on("error", () => {});
    const head = `HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: ${computeAcceptKey(req.headers["sec-websocket-key"]!)}\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n`;
    socket.end(Buffer.concat([Buffer.from(head), ...data]));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const script = `import { WebSocketClient } from "${new URL("../../src/ws/client.ts", import.meta.url)}";
    process.on("uncaughtException", (err) => console.log(err.message));
    const client = new WebSocketClient("ws://127.0.0.1:${(server.address() as AddressInfo).port}/", { compress: true });
    ${listeners}`;
  const output = await new Promise<string>((resolve, reject) => {
    execFile(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], (err, stdout) => (err ? reject(err) : resolve(stdout)));
  });
  return output.trim().split("\n");
}

describe("WebSocketClient with invalid data from the server", () => {
  const length = (bytes: number) => {
    const buffer = Buffer.alloc(8);
    buffer.writeBigUInt64BE(BigInt(bytes));
    return buffer;
  };
  const mebibyte = Buffer.alloc(1024 * 1024);
  const fragments = Array.from({ length: 65 }, (_, i) => Buffer.concat([Buffer.from([i === 0 ? 0x2 : CONTINUATION, 127]), length(mebibyte.length), mebibyte]));
  const cases: Array<[string, Buffer[], number]> = [
    ["a masked frame", [Buffer.from([FIN | TEXT, 0x81, 1, 2, 3, 4, 0x60])], 1002],
    ["opcode 3", [frame(FIN | 0x3, Buffer.from("x"))], 1002],
    ["opcode 11", [frame(FIN | 0xb, Buffer.from("x"))], 1002],
    ["RSV2", [frame(FIN | 0x20 | TEXT, Buffer.from("x"))], 1002],
    ["a ping of 126 bytes", [Buffer.from([FIN | 0x9, 126, 0, 126]), Buffer.alloc(126)], 1002],
    ["a frame over 128 MB", [Buffer.from([FIN | 0x2, 127]), length(200 * 1024 * 1024)], 1009],
    ["a fragmented message over 64 MB", fragments, 1009],
    ["invalid UTF-8", [frame(FIN | TEXT, Buffer.from([0xc3, 0x28]))], 1007],
    ["invalid UTF-8 in fragments", [frame(TEXT, Buffer.from([0xc3])), frame(FIN | CONTINUATION, Buffer.from([0x28]))], 1007],
    ["invalid UTF-8 in a compressed message", [frame(FIN | RSV1 | TEXT, deflate(Buffer.from([0xc3, 0x28])))], 1007],
    ["corrupt compressed data", [frame(FIN | RSV1 | TEXT, Buffer.from([0xff, 0xff, 0xff, 1, 2, 3]))], 1007],
  ];
  for (const [name, data, code] of cases) {
    it(`closes with ${code} after ${name}`, { timeout: 4000 }, async (t) => {
      const later = [frame(FIN | RSV1 | TEXT, deflate("later")), frame(FIN | TEXT, Buffer.from("later"))];
      const { client, events } = await receive(t, [...data, ...later]);
      assert.deepEqual(events, ["open", "ERR_WS_PROTOCOL", code]);
      assert.equal(client.state, "closed");
    });
  }

  it("sends the close code to the server", { timeout: 2000 }, async (t) => {
    assert.equal((await receive(t, [frame(FIN | 0x3, Buffer.from("x"))])).closeCode, 1002);
  });

  it("gives only a close event after close()", { timeout: 2000 }, async (t) => {
    const data = Buffer.concat([frame(FIN | TEXT, Buffer.from([0xc3, 0x28])), frame(FIN | TEXT, Buffer.from("later")), frame(FIN | 0x8, Buffer.from([0x03, 0xe8]))]);
    const { events } = await receive(
      t,
      [],
      (server) => server.once("data", () => server.write(data)),
      (client) => client.close(),
    );
    assert.deepEqual(events, ["open", 1007]);
  });

  it("calls an error listener that throws once", { timeout: 5000 }, async (t) => {
    const listeners = `client.on("error", (err) => { console.log(err.code); throw new Error("from error"); });
      client.on("close", (code) => console.log(String(code)));`;
    const lines = await printedBy(t, listeners, [frame(FIN | RSV1 | TEXT, Buffer.from([0xff, 0xff, 0xff, 1, 2, 3]))]);
    assert.deepEqual(lines, ["ERR_WS_PROTOCOL", "from error", "1007"]);
  });

  it("does not keep the process alive after close() when the connection has ended", { timeout: 5000 }, async (t) => {
    const lines = await printedBy(t, `client.on("open", () => client.close()); client.on("close", (code) => console.log(String(code)));`, []);
    assert.deepEqual(lines, ["1006"]);
  });

  it("still refuses reserved codes in close()", { timeout: 2000 }, async () => {
    await withCompressedConnection(async (client) => {
      for (const code of [1002, 1007, 1009]) assert.throws(() => client.close(code), { code: "ERR_WS_INVALID_CLOSE_CODE" });
    });
  });
});

describe("WebSocketClient order of compressed messages", () => {
  it("delivers the rest after a listener throws, and reports each exception", { timeout: 5000 }, async (t) => {
    const listeners = `for (const event of ["message", "close"]) client.on(event, (value) => { console.log(String(value)); throw new Error("from " + value); });`;
    const lines = await printedBy(t, listeners, [frame(FIN | RSV1 | TEXT, deflate("one")), frame(FIN | TEXT, Buffer.from("two"))]);
    assert.deepEqual(lines, ["one", "two", "from one", "from two", "1006", "from 1006"]);
  });

  it("delivers each message once and before the close of the server", { timeout: 2000 }, async (t) => {
    const messages = [frame(FIN | RSV1 | TEXT, deflate("one")), frame(FIN | RSV1 | TEXT, deflate("two")), frame(FIN | TEXT, Buffer.from("three"))];
    const { events } = await receive(t, [Buffer.concat([...messages, frame(FIN | 0x8, Buffer.from([0x03, 0xe8]))])]);
    assert.deepEqual(events, ["open", "one", "two", "three", 1000]);
  });

  it("delivers a message that arrives just before the connection ends", { timeout: 2000 }, async (t) => {
    const { events } = await receive(t, [frame(FIN | RSV1 | TEXT, deflate("last"))], (server) => server.end());
    assert.deepEqual(events, ["open", "last", 1006]);
  });
});

describe("WebSocketClient with a certificate revocation list and stealth", () => {
  it("reports an error and does not connect", { timeout: 2000 }, async (t) => {
    const server = net.createServer();
    let connections = 0;
    server.on("connection", () => connections++);
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    t.after(() => server.close());
    const client = new WebSocketClient(`wss://localhost:${(server.address() as AddressInfo).port}/`, { stealth: true, insecure: true, tls: { crl: "list" } });
    const [err] = await once(client, "error");
    assert.equal(err.message, "Stealth TLS does not support certificate revocation lists");
    assert.equal(client.state, "closed");
    assert.equal(connections, 0);
  });
});

for (const [name, secure, options] of [
  ["ws", false, {}],
  ["wss", true, {}],
  ["wss with stealth", true, { stealth: true }],
] as Array<[string, boolean, WebSocketOptions]>) {
  describe(`WebSocketClient connecting over ${name}`, () => {
    /** Start a server and a client. `closed` resolves when the server sees the connection close. */
    async function connect(t: TestContext, answer: (peer: Duplex, key: string) => void, extra: WebSocketOptions = {}, handshake = true) {
      const plain = net.createServer();
      const server = secure && handshake ? tls.createServer(createSelfSignedCert()) : plain;
      let markClosed = () => {};
      const closed = new Promise<void>((resolve) => (markClosed = resolve));
      const sockets: net.Socket[] = [];
      server.on("connection", (raw: net.Socket) => {
        sockets.push(raw);
        raw.on("error", () => {});
        raw.on("close", markClosed);
        t.after(() => raw.destroy());
      });
      server.on("tlsClientError", () => {});
      server.on(secure && handshake ? "secureConnection" : "connection", (peer: Duplex) => {
        peer.on("error", () => {});
        peer.once("data", (chunk: Buffer) => answer(peer, /Sec-WebSocket-Key: (\S+)/.exec(chunk.toString("latin1"))?.[1] ?? ""));
      });
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      t.after(() => server.close());
      const client = new WebSocketClient(`${secure ? "wss" : "ws"}://localhost:${(server.address() as AddressInfo).port}/`, { insecure: true, ...options, ...extra });
      return { client, events: record(client), closed, sockets };
    }
    const accept = (peer: Duplex, key: string) => void peer.write(`HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: ${computeAcceptKey(key)}\r\n\r\n`);

    const failures: Array<[string, (peer: Duplex) => void, WebSocketOptions, string]> = [
      ["a refused status", (peer) => void peer.write("HTTP/1.1 404 Not Found\r\n\r\n"), {}, "ERR_WS_UPGRADE"],
      ["a wrong accept key", (peer) => void peer.write("HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: no\r\n\r\n"), {}, "ERR_WS_UPGRADE"],
      ["an invalid client header", () => {}, { headers: { "X-A": "a\r\nb" } }, "ERR_VALIDATION"],
      ["a server that does not answer", () => {}, { timeout: 150 }, "ERR_WS_TIMEOUT"],
      ["a server that hangs up", (peer) => void peer.end(), {}, "ERR_WS_UPGRADE"],
      ["a server that hangs up during its answer", (peer) => void peer.end("HTTP/1.1 101 Switching"), {}, "ERR_WS_UPGRADE"],
    ];
    for (const [reason, answer, extra, code] of failures) {
      it(`closes the socket and reports an error and one close after ${reason}`, { timeout: 2000 }, async (t) => {
        const { client, events, closed } = await connect(t, answer, extra);
        await Promise.all([closed, closeOf(client)]);
        await new Promise((resolve) => setTimeout(resolve, 20));
        assert.deepEqual(events, [code, 1006]);
        assert.equal(client.state, "closed");
      });
    }

    it("reports an error and one close when nothing listens on the port", { timeout: 2000 }, async () => {
      const client = new WebSocketClient(`${secure ? "wss" : "ws"}://127.0.0.1:1/`, options);
      const events = record(client);
      await closeOf(client);
      await new Promise((resolve) => setTimeout(resolve, 20));
      assert.deepEqual([events.length, typeof events[0], events[1], client.state], [2, "string", 1006, "closed"]);
    });

    it("delivers a message and the end that come together with the answer", { timeout: 2000 }, async (t) => {
      const { client, events } = await connect(t, (peer, key) => {
        accept(peer, key);
        peer.end(frame(FIN | TEXT, Buffer.from("hi")));
      });
      await once(client, "close");
      assert.deepEqual([events, client.state], [["open", "hi", 1006], "closed"]);
    });

    for (const [when, act, expected] of [
      ["reports an error and one close when an open connection breaks", () => {}, ["open", "ECONNRESET", 1006]],
      ["reports only a close when the connection breaks after close()", (client: WebSocketClient) => client.close(), ["open", 1006]],
    ] as const) {
      it(when, { timeout: 2000 }, async (t) => {
        const { client, events, sockets } = await connect(t, accept);
        await once(client, "open");
        act(client);
        const ended = closeOf(client);
        sockets[0]!.resetAndDestroy();
        await ended;
        await new Promise((resolve) => setTimeout(resolve, 20));
        assert.deepEqual([events, client.state], [expected, "closed"]);
      });
    }

    it("ends the connection 30 seconds after close() when the server does not answer", { timeout: 2000 }, async (t) => {
      const { client, events, closed } = await connect(t, accept);
      await once(client, "open");
      t.mock.timers.enable({ apis: ["setTimeout"] });
      client.close();
      t.mock.timers.tick(29_999);
      await new Promise((resolve) => setImmediate(resolve));
      assert.deepEqual([client.state, events], ["closing", ["open"]]);
      const ended = closeOf(client);
      t.mock.timers.tick(1);
      await Promise.all([closed, ended]);
      assert.deepEqual([client.state, events], ["closed", ["open", 1006]]);
    });

    it("stays open when it is quiet for longer than the timeout", { timeout: 2000 }, async (t) => {
      const { client, events } = await connect(t, accept, { timeout: 100 });
      await once(client, "open");
      await new Promise((resolve) => setTimeout(resolve, 250));
      assert.deepEqual([client.state, events], ["open", ["open"]]);
      client.close();
    });

    it("can be cancelled right after it is created", { timeout: 2000 }, async (t) => {
      const { client, events } = await connect(t, accept);
      client.close();
      assert.equal(client.state, "closing");
      await once(client, "close");
      await new Promise((resolve) => setTimeout(resolve, 50));
      assert.deepEqual([client.state, events], ["closed", [1006]]);
    });

    it("can be cancelled during the upgrade", { timeout: 2000 }, async (t) => {
      let answerNow = () => {};
      const asked = new Promise<void>((resolve) => {
        answerNow = resolve;
      });
      const { client, events, closed } = await connect(t, (peer, key) => {
        answerNow();
        setTimeout(() => accept(peer, key), 50);
      });
      await asked;
      client.close();
      await closed;
      await new Promise((resolve) => setTimeout(resolve, 80));
      assert.deepEqual([client.state, events], ["closed", [1006]]);
    });

    if (secure) {
      it("can be cancelled during the TLS handshake", { timeout: 2000 }, async (t) => {
        let greet = () => {};
        const greeted = new Promise<void>((resolve) => (greet = resolve));
        const { client, events, closed } = await connect(t, () => greet(), {}, false);
        await greeted;
        client.close();
        await closed;
        assert.deepEqual([client.state, events], ["closed", [1006]]);
      });
    }

    it("can be cancelled during the DNS lookup, and its timeout covers the lookup", { timeout: 2000 }, async (t) => {
      const lookup = t.mock.method(dns, "lookup", () => {});
      const url = `${secure ? "wss" : "ws"}://example.test/`;
      const cancelled = new WebSocketClient(url, options);
      const events = record(cancelled);
      await new Promise((resolve) => setTimeout(resolve, 20));
      assert.equal(lookup.mock.callCount(), 1);
      cancelled.close();
      await once(cancelled, "close");
      assert.deepEqual([cancelled.state, events], ["closed", [1006]]);

      const [err] = await once(new WebSocketClient(url, { ...options, timeout: 100 }), "error");
      assert.match(err.message, /timed out/);
    });
  });
}

describe("WebSocketClient with a timeout that a timer cannot hold", () => {
  it("is refused at once", () => {
    assert.throws(() => new WebSocketClient("ws://127.0.0.1:1/", { timeout: 2147483648 }), { code: "ERR_VALIDATION" });
  });
});

describe("WebSocketClient with a Headers object", () => {
  it("is refused at once instead of connecting without the headers", () => {
    const headers = new Headers({ authorization: "Bearer token" }) as unknown as Record<string, string>;
    assert.throws(() => new WebSocketClient("ws://127.0.0.1:1/", { headers }), { code: "ERR_VALIDATION", message: "headers must be a plain object" });
  });
});

describe("WebSocketClient with an IPv6 address", () => {
  for (const [scheme, origin, options] of [
    ["ws", "http", {}],
    ["wss", "https", { stealth: true, insecure: true }],
  ] as const) {
    it(`connects over ${scheme} without a DNS lookup, and keeps the brackets in its headers`, { timeout: 2000 }, async (t) => {
      const server = scheme === "ws" ? http.createServer() : https.createServer(createSelfSignedCert());
      let headers: http.IncomingHttpHeaders = {};
      server.on("upgrade", (req: http.IncomingMessage, socket: Duplex) => {
        t.after(() => socket.destroy());
        socket.on("error", () => {});
        headers = req.headers;
        socket.write(`HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: ${computeAcceptKey(headers["sec-websocket-key"]!)}\r\n\r\n`);
      });
      server.listen(0, "::1");
      await once(server, "listening");
      t.after(() => server.close());
      const lookup = t.mock.method(dns, "lookup");
      const host = `[::1]:${(server.address() as AddressInfo).port}`;
      const client = new WebSocketClient(`${scheme}://${host}/`, options);
      await once(client, "open");
      assert.deepEqual([headers.host, headers.origin, lookup.mock.callCount()], [host, `${origin}://${host}`, 0]);
    });
  }
});
