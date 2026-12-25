/**
 * Unit tests for src/http/pool.ts
 * Cleanup of HTTP/2 connections with and without open streams, and connections above the limit, on a mock clock.
 */
import { describe, it, type TestContext } from "node:test";
import { strict as assert } from "node:assert";
import { once } from "node:events";
import { Duplex } from "node:stream";
import { ConnectionPool, type PoolEntry, type PoolOptions } from "../../src/http/pool.js";
import { Flags, FrameType, writeFrame } from "../../src/http/h2/frames.js";
import type { TLSSocket } from "../../src/tls/types.js";

const ORIGIN = "https://localhost:443";
const RESPONSE = writeFrame({ type: FrameType.HEADERS, flags: Flags.END_HEADERS | Flags.END_STREAM, streamId: 1, payload: Buffer.from([0x88]) });

function createPool(t: TestContext, options?: PoolOptions): ConnectionPool {
  t.mock.timers.enable({ apis: ["setInterval", "Date"] });
  const pool = new ConnectionPool(options);
  t.after(() => pool.close());
  return pool;
}

function createSocket(): TLSSocket {
  const socket = new Duplex({ read() {}, write: (_chunk, _encoding, callback) => callback() });
  return Object.assign(socket, {
    connectionInfo: { version: "TLSv1.3", alpnProtocol: "h2", cipher: "" },
    destroyTLS: () => void socket.destroy(),
  });
}

/** Open a stream on the connection. The returned function ends it with a response. */
function openStream(entry: PoolEntry): () => Promise<void> {
  const response = entry.h2Client!.request({ url: `${ORIGIN}/` });
  response.catch(() => {});
  return async () => {
    entry.socket.push(RESPONSE);
    assert.equal((await response).status, 200);
  };
}

function advance(t: TestContext, seconds: number, onTick?: () => void): void {
  for (let elapsed = 0; elapsed < seconds; elapsed += 30) {
    t.mock.timers.tick(30_000);
    onTick?.();
  }
}

describe("ConnectionPool with HTTP/2 connections", () => {
  it("closes an idle connection that had no stream", (t) => {
    const pool = createPool(t);
    const entry = pool.put(ORIGIN, createSocket(), "h2");
    advance(t, 60);
    assert.equal(pool.size, 1);
    advance(t, 30);
    assert.equal(pool.size, 0);
    assert.equal(entry.socket.destroyed, true);
  });

  it("counts idle time from the end of the last stream", { timeout: 2000 }, async (t) => {
    const pool = createPool(t);
    const entry = pool.put(ORIGIN, createSocket(), "h2");
    const endStream = openStream(entry);
    advance(t, 120);
    assert.equal(pool.size, 1);
    await endStream();
    advance(t, 60);
    assert.equal(pool.size, 1);
    assert.equal(entry.socket.destroyed, false);
    advance(t, 30);
    assert.equal(pool.size, 0);
    assert.equal(entry.socket.destroyed, true);
  });

  it("reuses a connection whose stream is open for longer than the idle timeout", (t) => {
    const pool = createPool(t);
    const entry = pool.put(ORIGIN, createSocket(), "h2");
    openStream(entry);
    advance(t, 120);
    assert.equal(pool.get(ORIGIN), entry);
  });

  it("closes a connection over the maximum age only after its stream ends", { timeout: 2000 }, async (t) => {
    const pool = createPool(t);
    const entry = pool.put(ORIGIN, createSocket(), "h2");
    const endStream = openStream(entry);
    advance(t, 330, () => pool.get(ORIGIN));
    assert.equal(pool.get(ORIGIN), undefined);
    assert.equal(pool.size, 1);
    await endStream();
    advance(t, 30);
    assert.equal(pool.size, 0);
    assert.equal(entry.socket.destroyed, true);
  });

  it("evicts an idle connection before an older one with an open stream", (t) => {
    const pool = createPool(t, { maxTotalConnections: 2 });
    const active = pool.put("https://a:443", createSocket(), "h2");
    openStream(active);
    t.mock.timers.tick(1000);
    const idle = pool.put("https://b:443", createSocket(), "h2");
    t.mock.timers.tick(1000);
    pool.put("https://c:443", createSocket(), "h2");
    assert.equal(pool.size, 2);
    assert.equal(active.socket.destroyed, false);
    assert.equal(idle.socket.destroyed, true);
  });
});

describe("ConnectionPool above the limit per origin", () => {
  /** Open one connection more than the limit while all of them are busy. */
  function exceedLimit(t: TestContext): { pool: ConnectionPool; entries: PoolEntry[] } {
    const pool = createPool(t, { maxConnectionsPerOrigin: 2 });
    const entries = [1, 2, 3].map(() => pool.put(ORIGIN, createSocket(), "h1"));
    assert.equal(pool.size, 3);
    assert.ok(entries.every((entry) => !entry.socket.destroyed));
    for (const entry of entries) pool.release(entry);
    return { pool, entries };
  }

  it("returns to the limit with the next connection", (t) => {
    const { pool, entries } = exceedLimit(t);
    pool.put(ORIGIN, createSocket(), "h1");
    assert.equal(pool.size, 2);
    assert.deepEqual(
      entries.map((entry) => entry.socket.destroyed),
      [true, true, false],
    );
  });

  it("closes every connection after the idle timeout", (t) => {
    const { pool, entries } = exceedLimit(t);
    advance(t, 90);
    assert.equal(pool.size, 0);
    assert.ok(entries.every((entry) => entry.socket.destroyed));
  });
});

describe("ConnectionPool with a closed connection", () => {
  for (const protocol of ["h1", "h2"] as const) {
    it(`removes an idle ${protocol} connection when its socket closes`, async (t) => {
      const pool = createPool(t);
      const entry = pool.put(ORIGIN, createSocket(), protocol);
      pool.release(entry);
      entry.socket.destroy();
      await once(entry.socket, "close");
      assert.equal(pool.size, 0);
      assert.equal(pool.get(ORIGIN), undefined);
    });
  }
});
