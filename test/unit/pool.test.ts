/**
 * Unit tests for src/http/pool.ts
 * Cleanup of HTTP/2 connections with and without open streams, and requests at a connection limit, on a mock clock.
 */
import { describe, it, type TestContext } from "node:test";
import { strict as assert } from "node:assert";
import { once } from "node:events";
import { Duplex } from "node:stream";
import { ConnectionPool, type PoolEntry, type PoolOptions } from "../../src/http/pool.js";
import { buildSettingsFrame, Flags, FrameType, writeFrame } from "../../src/http/h2/frames.js";
import type { TLSSocket } from "../../src/tls/types.js";

const ORIGIN = "https://localhost:443";
const KEY = "key";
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
    const entry = pool.put(ORIGIN, KEY, createSocket(), "h2");
    advance(t, 60);
    assert.equal(pool.size, 1);
    advance(t, 30);
    assert.equal(pool.size, 0);
    assert.equal(entry.socket.destroyed, true);
  });

  it("counts idle time from the end of the last stream", { timeout: 2000 }, async (t) => {
    const pool = createPool(t);
    const entry = pool.put(ORIGIN, KEY, createSocket(), "h2");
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
    const entry = pool.put(ORIGIN, KEY, createSocket(), "h2");
    openStream(entry);
    advance(t, 120);
    assert.equal(pool.get(ORIGIN, KEY), entry);
  });

  it("closes a connection over the maximum age only after its stream ends", { timeout: 2000 }, async (t) => {
    const pool = createPool(t);
    const entry = pool.put(ORIGIN, KEY, createSocket(), "h2");
    const endStream = openStream(entry);
    advance(t, 330, () => pool.get(ORIGIN, KEY));
    assert.equal(pool.get(ORIGIN, KEY), undefined);
    assert.equal(pool.size, 1);
    await endStream();
    advance(t, 30);
    assert.equal(pool.size, 0);
    assert.equal(entry.socket.destroyed, true);
  });

  it("evicts an idle connection before an older one with an open stream", async (t) => {
    const pool = createPool(t, { maxTotalConnections: 2 });
    const active = pool.put("https://a:443", KEY, createSocket(), "h2");
    openStream(active);
    t.mock.timers.tick(1000);
    const idle = pool.put("https://b:443", KEY, createSocket(), "h2");
    t.mock.timers.tick(1000);
    assert.equal(await pool.acquire("https://c:443", KEY), undefined);
    pool.put("https://c:443", KEY, createSocket(), "h2");
    assert.equal(pool.size, 2);
    assert.equal(active.socket.destroyed, false);
    assert.equal(idle.socket.destroyed, true);
  });
});

describe("ConnectionPool at a limit", () => {
  /** Take a place and open a connection in it, as the negotiator does. */
  async function open(pool: ConnectionPool, origin: string): Promise<PoolEntry> {
    assert.equal(await pool.acquire(origin, KEY), undefined);
    const entry = pool.put(origin, KEY, createSocket(), "h1");
    pool.freePlace(origin);
    return entry;
  }

  it("counts connections that are still opening, and serves the oldest request first", { timeout: 2000 }, async (t) => {
    const pool = createPool(t, { maxConnectionsPerOrigin: 2 });
    const entry = await open(pool, ORIGIN);
    assert.equal(await pool.acquire(ORIGIN, KEY), undefined);
    const served: string[] = [];
    const waiting = ["first", "second"].map(async (name) => {
      const result = await pool.acquire(ORIGIN, KEY);
      served.push(name);
      return result;
    });
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(served, []);
    pool.release(entry);
    assert.equal(await waiting[0], entry);
    assert.deepEqual(served, ["first"]);
    pool.freePlace(ORIGIN);
    assert.equal(await waiting[1], undefined);
  });

  it("closes an idle connection of another origin first, and then gives its place to a request that waits for the total limit", { timeout: 2000 }, async (t) => {
    const pool = createPool(t, { maxTotalConnections: 2 });
    const entries = [await open(pool, "https://a:443"), await open(pool, "https://b:443")];
    const waiting = pool.acquire("https://c:443", KEY);
    await new Promise((resolve) => setImmediate(resolve));
    assert.ok(entries.every((entry) => !entry.socket.destroyed));
    let closed = false;
    entries[1]!.socket.once("close", () => (closed = true));
    pool.release(entries[1]!);
    assert.equal(await waiting, undefined);
    assert.equal(closed, true);
    assert.equal(entries[0]!.socket.destroyed, false);
  });

  it("opens no more than 64 connections in total, and replaces the first one that is free", { timeout: 2000 }, async (t) => {
    const pool = createPool(t);
    const entries: PoolEntry[] = [];
    for (let i = 0; i < 64; i++) entries.push(await open(pool, `https://host${i}:443`));
    let closed = false;
    let served = false;
    entries[40]!.socket.once("close", () => (closed = true));
    const waiting = pool.acquire("https://last:443", KEY).then((entry) => {
      served = true;
      return entry;
    });
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual([served, pool.size, entries.filter((entry) => entry.socket.destroyed).length], [false, 64, 0]);
    pool.release(entries[40]!);
    assert.equal(await waiting, undefined);
    assert.equal(closed, true);
    pool.put("https://last:443", KEY, createSocket(), "h1");
    pool.freePlace("https://last:443");
    assert.equal(pool.size, 64);
    assert.deepEqual(
      entries.filter((entry) => entry.socket.destroyed),
      [entries[40]],
    );
  });

  it("closes a connection that finishes opening after the pool is closed", { timeout: 2000 }, async (t) => {
    const pool = createPool(t);
    assert.equal(await pool.acquire(ORIGIN, KEY), undefined);
    pool.close();
    const socket = createSocket();
    assert.throws(() => pool.put(ORIGIN, KEY, socket, "h1"), { code: "ERR_SESSION_CLOSED" });
    assert.equal(socket.destroyed, true);
  });

  it("closes every HTTP/2 connection of an origin", (t) => {
    const pool = createPool(t);
    const entries = [1, 2, 3].map(() => {
      const entry = pool.put(ORIGIN, KEY, createSocket(), "h2");
      entry.h2Client!.onClose = () => pool.remove(entry);
      return entry;
    });
    pool.close();
    assert.ok(entries.every((entry) => entry.socket.destroyed));
  });
});

describe("ConnectionPool with an HTTP/2 connection that has no free stream", () => {
  const nextTurn = () => new Promise((resolve) => setImmediate(resolve));

  it("does not close it for another origin after a waiting request got its stream", { timeout: 2000 }, async (t) => {
    const pool = createPool(t, { maxTotalConnections: 1 });
    const entry = pool.put(ORIGIN, KEY, createSocket(), "h2");
    const endStream = openStream(entry);
    entry.socket.push(buildSettingsFrame([{ id: 3, value: 1 }]));
    await nextTurn();
    const waiting = pool.acquire(ORIGIN, KEY);
    let otherServed = false;
    pool.acquire("https://other:443", KEY).then(
      () => (otherServed = true),
      () => {},
    );
    await endStream();
    assert.equal(await waiting, entry);
    await nextTurn();
    assert.deepEqual([entry.socket.destroyed, otherServed], [false, false]);
  });

  it("closes it after the idle timeout, and gives the waiting request a new place", { timeout: 2000 }, async (t) => {
    const pool = createPool(t);
    const entry = pool.put(ORIGIN, KEY, createSocket(), "h2");
    entry.socket.push(buildSettingsFrame([{ id: 3, value: 0 }]));
    await nextTurn();
    const waiting = pool.acquire(ORIGIN, KEY);
    advance(t, 90);
    assert.equal(await waiting, undefined);
    assert.equal(entry.socket.destroyed, true);
  });
});

describe("ConnectionPool with connections of different keys", () => {
  const nextTurn = () => new Promise((resolve) => setImmediate(resolve));

  it("gives a request only a connection with its key, and counts all keys toward the limit of the origin", { timeout: 2000 }, async (t) => {
    const pool = createPool(t, { maxConnectionsPerOrigin: 2 });
    const a = pool.put(ORIGIN, "a", createSocket(), "h2");
    const endStream = openStream(a);
    a.socket.push(buildSettingsFrame([{ id: 3, value: 1 }]));
    await nextTurn();

    const served: string[] = [];
    const acquire = async (key: string) => {
      const entry = await pool.acquire(ORIGIN, key);
      served.push(key);
      return entry;
    };
    const waitingA = acquire("a");
    assert.equal(await acquire("b"), undefined);
    const b = pool.put(ORIGIN, "b", createSocket(), "h1");
    pool.freePlace(ORIGIN);
    const waitingC = acquire("c");
    await nextTurn();
    assert.deepEqual(served, ["b"]);

    pool.release(b);
    assert.equal(await waitingC, undefined);
    assert.deepEqual([b.socket.destroyed, a.socket.destroyed, served], [true, false, ["b", "c"]]);
    await endStream();
    assert.equal(await waitingA, a);
  });
});

describe("ConnectionPool with a closed connection", () => {
  for (const protocol of ["h1", "h2"] as const) {
    it(`removes an idle ${protocol} connection when its socket closes`, async (t) => {
      const pool = createPool(t);
      const entry = pool.put(ORIGIN, KEY, createSocket(), protocol);
      pool.release(entry);
      entry.socket.destroy();
      await once(entry.socket, "close");
      assert.equal(pool.size, 0);
      assert.equal(pool.get(ORIGIN, KEY), undefined);
    });
  }
});
