/**
 * Unit tests for src/tls/stealth/engine.ts
 * A stealth connection that ends or fails after the handshake, on TLS 1.2 and 1.3.
 * Also record sizes, the limits of the handshake, options that it refuses, and the protocols that it offers.
 */
import { describe, it, type TestContext } from "node:test";
import { strict as assert } from "node:assert";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import * as net from "node:net";
import type { Duplex } from "node:stream";
import * as tls from "node:tls";
import { getProfile } from "../../src/fingerprints/database.js";
import { StealthTLSEngine } from "../../src/tls/stealth/engine.js";
import { ExtensionType } from "../../src/tls/constants.js";
import { createSelfSignedCert } from "../helpers/self-signed.js";

const cert = createSelfSignedCert();

/** A record that does not decrypt. OpenSSL answers it with the fatal alert bad_record_mac (20). */
const BAD_RECORD = Buffer.concat([Buffer.from([0x17, 0x03, 0x03, 0x00, 0x28]), Buffer.alloc(40)]);

async function listen(t: TestContext, server: net.Server): Promise<number> {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  return (server.address() as net.AddressInfo).port;
}

function startServer(t: TestContext, version: tls.SecureVersion, onConnection: (peer: tls.TLSSocket) => void = () => {}, options: tls.TlsOptions = {}): Promise<number> {
  const server = tls.createServer({ ...cert, ...options, minVersion: version, maxVersion: version, ecdhCurve: version === "TLSv1.2" ? "prime256v1" : "X25519" }, (peer) => {
    peer.on("error", () => {});
    onConnection(peer);
  });
  server.on("tlsClientError", () => {});
  return listen(t, server);
}

async function connect(t: TestContext, port: number): Promise<{ socket: net.Socket; stream: Duplex }> {
  const socket = net.connect(port, "127.0.0.1");
  t.after(() => socket.destroy());
  await once(socket, "connect");
  const stream = await new StealthTLSEngine().connect({ host: "127.0.0.1", port, servername: "localhost", insecure: true, socket });
  return { socket, stream: stream as unknown as Duplex };
}

for (const [version, flights] of [
  ["TLSv1.2", 2],
  ["TLSv1.3", 1],
] as const) {
  describe(`stealth connection after the ${version} handshake`, () => {
    it("keeps the process alive when an alert arrives and nobody listens", { timeout: 2000 }, async (t) => {
      const { socket, stream } = await connect(t, await startServer(t, version));
      const closed = new Promise((resolve) => stream.once("close", resolve));
      socket.write(BAD_RECORD);
      await closed;
      assert.equal((stream.errored as { alertCode?: number } | null)?.alertCode, 20);
    });

    it("closes when the server closes", { timeout: 2000 }, async (t) => {
      const { stream } = await connect(t, await startServer(t, version, (peer) => peer.end("bye")));
      stream.resume();
      await once(stream, "close");
      assert.equal(stream.errored, null);
    });

    it("works when the server asks for a client certificate but does not require one", { timeout: 2000 }, async (t) => {
      const port = await startServer(t, version, (peer) => peer.end(JSON.stringify(peer.getPeerCertificate())), { requestCert: true, rejectUnauthorized: false });
      const { stream } = await connect(t, port);
      const chunks: Buffer[] = [];
      for await (const chunk of stream) chunks.push(chunk as Buffer);
      assert.equal(Buffer.concat(chunks).toString(), "{}");
    });

    it("splits writes into records and delivers every size", { timeout: 2000 }, async (t) => {
      const received: Buffer[] = [];
      let total = 0;
      const { stream } = await connect(
        t,
        await startServer(t, version, (peer) => {
          peer.on("data", (chunk: Buffer) => {
            received.push(chunk);
            total += chunk.length;
            if (total === sent.length) peer.write("done");
          });
        }),
      );
      const parts = [1, 0, 16384, 16385, 65536, 1048576].map((size) => randomBytes(size));
      const sent = Buffer.concat(parts);
      const answered = once(stream, "data");
      for (const part of parts) await new Promise<void>((resolve, reject) => stream.write(part, (err) => (err ? reject(err) : resolve())));
      await answered;
      assert.ok(Buffer.concat(received).equals(sent));
    });

    it("leaves only its own listeners on the socket", { timeout: 2000 }, async (t) => {
      const { socket } = await connect(t, await startServer(t, version));
      assert.equal(socket.listenerCount("data"), 1);
      assert.equal(socket.listenerCount("close"), 1);
    });

    it("rejects when an alert arrives together with the server's Finished", { timeout: 2000 }, async (t) => {
      const port = await startServer(t, version);
      const proxy = net.createServer((client) => {
        const upstream = net.connect(port, "127.0.0.1");
        const held: Buffer[] = [];
        let flight = 0;
        client.on("error", () => {});
        client.on("data", (chunk: Buffer) => upstream.write(chunk));
        client.on("close", () => upstream.destroy());
        upstream.on("error", () => {});
        upstream.on("data", (chunk: Buffer) => {
          flight++;
          if (flight < flights) {
            client.write(chunk);
            return;
          }
          held.push(chunk);
          if (flight === flights) upstream.write(BAD_RECORD);
          else client.write(Buffer.concat(held.splice(0)));
        });
      });
      await assert.rejects(connect(t, await listen(t, proxy)), { name: "TLSError", alertCode: 20 });
    });
  });
}

describe("stealth handshake with a silent server", () => {
  /** Start a handshake that gets no answer. The second promise resolves when the server sees the socket close. */
  async function start(t: TestContext, options: { timeout?: number; signal?: AbortSignal }) {
    const server = net.createServer();
    const accepted = once(server, "connection");
    const port = await listen(t, server);
    const socket = net.connect(port, "127.0.0.1");
    t.after(() => socket.destroy());
    await once(socket, "connect");
    const [peer] = (await accepted) as [net.Socket];
    peer.on("error", () => {});
    peer.resume();
    const closed = new Promise((resolve) => peer.once("close", resolve));
    return { handshake: new StealthTLSEngine().connect({ host: "127.0.0.1", port, socket, ...options }), closed };
  }

  it("rejects at the timeout and closes the socket", { timeout: 2000 }, async (t) => {
    const { handshake, closed } = await start(t, { timeout: 100 });
    await assert.rejects(handshake, { name: "TLSError", message: "TLS handshake timed out" });
    await closed;
  });

  it("uses 30 seconds when no timeout is set", { timeout: 2000 }, async (t) => {
    const { mock } = t.mock.method(globalThis, "setTimeout");
    const controller = new AbortController();
    const { handshake } = await start(t, { signal: controller.signal });
    assert.ok(mock.calls.some((call) => call.arguments[1] === 30_000));
    controller.abort();
    await assert.rejects(handshake);
  });

  it("closes the socket when the signal aborts", { timeout: 2000 }, async (t) => {
    const controller = new AbortController();
    const { handshake, closed } = await start(t, { signal: controller.signal });
    controller.abort();
    await assert.rejects(handshake, { name: "TLSError", message: "TLS connection aborted" });
    await closed;
  });
});

describe("stealth connection with a certificate revocation list", () => {
  it("is refused before the ClientHello, and closes the socket", { timeout: 2000 }, async (t) => {
    const server = net.createServer();
    const accepted = once(server, "connection");
    const port = await listen(t, server);
    const socket = net.connect(port, "127.0.0.1");
    await once(socket, "connect");
    const [peer] = (await accepted) as [net.Socket];
    let received = 0;
    peer.on("data", (chunk: Buffer) => (received += chunk.length));
    const closed = once(peer, "close");
    await assert.rejects(new StealthTLSEngine().connect({ host: "127.0.0.1", port, socket, insecure: true, crl: "list" }), { name: "NLcURLError", code: "ERR_VALIDATION", message: "Stealth TLS does not support certificate revocation lists" });
    await closed;
    assert.equal(received, 0);
  });
});

describe("protocols in the stealth ClientHello", () => {
  /** Return the extension types and the ALPN list that the engine sends. */
  async function readHello(t: TestContext, alpnProtocols: string[] | undefined): Promise<{ types: number[]; alpn: string[] }> {
    const server = net.createServer();
    const accepted = once(server, "connection");
    const port = await listen(t, server);
    const controller = new AbortController();
    const connecting = new StealthTLSEngine().connect({ host: "127.0.0.1", port, alpnProtocols, signal: controller.signal }, getProfile("chrome136"));
    const [peer] = (await accepted) as [net.Socket];
    peer.on("error", () => {});
    const chunks: Buffer[] = [];
    let hello = Buffer.alloc(0);
    while (hello.length < 5 || hello.length < 5 + hello.readUInt16BE(3)) {
      const [chunk] = (await once(peer, "data")) as [Buffer];
      chunks.push(chunk);
      hello = Buffer.concat(chunks);
    }
    controller.abort();
    await assert.rejects(connecting);

    let offset = 5 + 4 + 2 + 32;
    offset += 1 + hello[offset]!;
    offset += 2 + hello.readUInt16BE(offset);
    offset += 1 + hello[offset]! + 2;
    const types: number[] = [];
    const alpn: string[] = [];
    while (offset < hello.length) {
      const type = hello.readUInt16BE(offset);
      const data = hello.subarray(offset + 4, offset + 4 + hello.readUInt16BE(offset + 2));
      types.push(type);
      if (type === 0x10) for (let i = 2; i < data.length; i += 1 + data[i]!) alpn.push(data.toString("ascii", i + 1, i + 1 + data[i]!));
      offset += 4 + data.length;
    }
    return { types: types.filter((type) => (type & 0x0f0f) !== 0x0a0a), alpn };
  }

  it("replaces the ALPN list and drops the settings for h2 when only HTTP/1.1 is offered", { timeout: 2000 }, async (t) => {
    const usual = await readHello(t, undefined);
    assert.deepEqual(usual.alpn, ["h2", "http/1.1"]);
    assert.deepEqual(await readHello(t, ["h2", "http/1.1"]), usual);
    assert.deepEqual(await readHello(t, ["http/1.1"]), { types: usual.types.filter((type) => type !== ExtensionType.APPLICATION_SETTINGS && type !== ExtensionType.APPLICATION_SETTINGS_OLD), alpn: ["http/1.1"] });
  });
});
