/**
 * Unit tests for src/tls/stealth/engine.ts
 * TLS 1.2 alerts that arrive after the handshake are encrypted.
 */
import { describe, it, type TestContext } from "node:test";
import { strict as assert } from "node:assert";
import { once } from "node:events";
import * as net from "node:net";
import * as tls from "node:tls";
import type { Duplex } from "node:stream";
import { StealthTLSEngine } from "../../src/tls/stealth/engine.js";
import { createSelfSignedCert } from "../helpers/self-signed.js";

const cert = createSelfSignedCert();

/** Connect the stealth engine to a TLS 1.2 server. Both close after the test. */
async function connect(t: TestContext, ciphers: string, onConnection: (peer: tls.TLSSocket) => void): Promise<{ socket: net.Socket; stream: Duplex }> {
  const server = tls.createServer({ ...cert, ciphers, maxVersion: "TLSv1.2", ecdhCurve: "prime256v1" }, (peer) => {
    peer.on("error", () => {});
    onConnection(peer);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const port = (server.address() as net.AddressInfo).port;
  const socket = net.connect(port, "127.0.0.1");
  t.after(() => {
    socket.destroy();
    server.close();
  });
  await once(socket, "connect");
  const stream = await new StealthTLSEngine().connect({ host: "127.0.0.1", port, servername: "localhost", insecure: true, socket });
  return { socket, stream: stream as unknown as Duplex };
}

describe("stealth TLS 1.2 alerts", () => {
  for (const cipher of ["ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-CHACHA20-POLY1305"]) {
    it(`ends the stream on close_notify with ${cipher}`, { timeout: 2000 }, async (t) => {
      const { stream } = await connect(t, cipher, (peer) => peer.end("hello"));
      const chunks: Buffer[] = [];
      for await (const chunk of stream) chunks.push(chunk as Buffer);
      assert.equal(Buffer.concat(chunks).toString(), "hello");
    });
  }

  it("reports the code of a fatal alert", { timeout: 2000 }, async (t) => {
    const { socket, stream } = await connect(t, "ECDHE-ECDSA-AES128-GCM-SHA256", () => {});
    const error = once(stream, "error");
    socket.write(Buffer.concat([Buffer.from([0x17, 0x03, 0x03, 0x00, 0x28]), Buffer.alloc(40)]));
    const [err] = await error;
    assert.equal(err.name, "TLSError");
    assert.equal(err.alertCode, 20);
    assert.equal(err.message, "TLS alert: level=2 desc=20");
  });
});
