/**
 * Unit tests for src/proxy/socks.ts and src/proxy/http-proxy.ts
 * Bytes that follow a proxy reply belong to the tunnel and must reach its first reader.
 */
import { describe, it, type TestContext } from "node:test";
import { strict as assert } from "node:assert";
import { once } from "node:events";
import * as net from "node:net";
import { httpProxyConnect } from "../../src/proxy/http-proxy.js";
import { socksConnect } from "../../src/proxy/socks.js";

const TUNNEL_DATA = Buffer.from("data for the tunnel ".repeat(2000));

/** Start a proxy that answers each message of the client with the next reply. */
async function startProxy(t: TestContext, replies: Buffer[]): Promise<{ host: string; port: number; timeout: number }> {
  const server = net.createServer((peer) => {
    const queue = [...replies];
    peer.on("error", () => {});
    peer.on("data", () => {
      const reply = queue.shift();
      if (reply) peer.write(reply);
      if (queue.length === 0) peer.end();
    });
    t.after(() => peer.destroy());
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  return { host: "127.0.0.1", port: (server.address() as net.AddressInfo).port, timeout: 1000 };
}

const reply = (...bytes: number[]) => Buffer.from(bytes);
const withData = (head: Buffer) => Buffer.concat([head, TUNNEL_DATA]);
const connected = reply(5, 0, 0, 1, 0, 0, 0, 0, 0, 0);

const cases: Array<[string, Buffer[], (proxy: { host: string; port: number; timeout: number }) => Promise<net.Socket>]> = [
  ["SOCKS5", [reply(5, 0), withData(connected)], (proxy) => socksConnect({ ...proxy, version: 5 }, "example.test", 80)],
  ["SOCKS5 with a login", [reply(5, 2), reply(1, 0), withData(connected)], (proxy) => socksConnect({ ...proxy, version: 5, username: "u", password: "p" }, "example.test", 80)],
  ["SOCKS5 with a host name in the reply", [reply(5, 0), withData(reply(5, 0, 0, 3, 2, 97, 98, 0, 80))], (proxy) => socksConnect({ ...proxy, version: 5 }, "example.test", 80)],
  ["SOCKS4", [withData(reply(0, 0x5a, 0, 0, 0, 0, 0, 0))], (proxy) => socksConnect({ ...proxy, version: 4 }, "example.test", 80)],
  ["HTTP CONNECT", [withData(Buffer.from("HTTP/1.1 200 OK\r\n\r\n"))], (proxy) => httpProxyConnect(proxy, "example.test", 80)],
];

describe("proxy replies that arrive together with tunnel data", () => {
  for (const [name, replies, connect] of cases) {
    it(`keeps the data after ${name}`, { timeout: 2000 }, async (t) => {
      const socket = await connect(await startProxy(t, replies));
      t.after(() => socket.destroy());
      await new Promise((resolve) => setTimeout(resolve, 20));
      const chunks: Buffer[] = [];
      socket.on("data", (chunk: Buffer) => chunks.push(chunk));
      await once(socket, "end");
      assert.ok(Buffer.concat(chunks).equals(TUNNEL_DATA));
    });
  }
});
