/**
 * Unit tests for src/tls/node-engine.ts
 * The engine talks to a local TLS server.
 */
import { describe, it } from "node:test";
import { strict as assert } from "node:assert";
import { getEventListeners, once } from "node:events";
import type { AddressInfo, Socket } from "node:net";
import * as tls from "node:tls";
import { NodeTLSEngine } from "../../src/tls/node-engine.js";
import { createSelfSignedCert } from "../helpers/self-signed.js";

describe("NodeTLSEngine with an abort signal", () => {
  it("listens to the signal only during the handshake", { timeout: 2000 }, async (t) => {
    const sockets: Socket[] = [];
    const server = tls.createServer(createSelfSignedCert());
    server.on("connection", (socket: Socket) => {
      sockets.push(socket);
      socket.on("error", () => {});
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    t.after(() => {
      for (const socket of sockets) socket.destroy();
      server.close();
    });
    const { signal } = new AbortController();
    const connecting = new NodeTLSEngine().connect({ host: "127.0.0.1", port: (server.address() as AddressInfo).port, insecure: true, signal });
    assert.equal(getEventListeners(signal, "abort").length, 1);
    const socket = await connecting;
    t.after(() => socket.destroyTLS());
    assert.equal(getEventListeners(signal, "abort").length, 0);
    assert.equal(socket.destroyed, false);
  });
});
