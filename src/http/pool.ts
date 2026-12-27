import type { Duplex } from "node:stream";
import type { TLSSocket } from "../tls/types.js";
import { H2Client } from "./h2/client.js";
import type { H2Profile } from "../fingerprints/types.js";
import type { NLcURLRequest } from "../core/request.js";
import { AbortError, NLcURLError, TimeoutError } from "../core/errors.js";
import { responseTimeout } from "./body-stream.js";

/** A pooled connection entry. */
export interface PoolEntry {
  /** Origin key (scheme + host + port). */
  origin: string;
  /** Key of the options that the connection was opened with. Only requests with the same key use it. */
  connectionKey: string;
  /** Underlying TLS socket. */
  socket: TLSSocket;
  /** Negotiated HTTP protocol version. */
  protocol: "h1" | "h2";
  /** HTTP/2 multiplexing client, if this is an h2 connection. */
  h2Client?: H2Client;
  /** Timestamp when the connection was created. */
  createdAt: number;
  /** Timestamp when the connection was last used. */
  lastUsed: number;
  /** Whether a request holds the HTTP/1.1 connection. */
  busy: boolean;
  /** Number of requests that got the HTTP/2 connection and have not opened their stream yet. */
  pendingStreams: number;
  /** Whether the connection takes no new requests and closes after its last one. */
  retired?: boolean;
}

/** A request that waits for a connection. */
interface Waiter {
  origin: string;
  connectionKey: string;
  resolve: (entry: PoolEntry | undefined | Promise<undefined>) => void;
  reject: (err: Error) => void;
}

/** Connection pool configuration. */
export interface PoolOptions {
  /** Maximum connections per origin. */
  maxConnectionsPerOrigin?: number;
  /** Maximum total connections across all origins. */
  maxTotalConnections?: number;
  /** Idle timeout in milliseconds before connections are closed. */
  idleTimeout?: number;
  /** Maximum connection age in milliseconds. */
  maxAge?: number;
}

const DEFAULT_POOL_OPTIONS: Required<PoolOptions> = {
  maxConnectionsPerOrigin: 6,
  maxTotalConnections: 64,
  idleTimeout: 60_000,
  maxAge: 300_000,
};

/** HTTP connection pool with idle eviction, limits per origin and in total, and a queue for requests above them. */
export class ConnectionPool {
  private readonly options: Required<PoolOptions>;
  private readonly connections = new Map<string, PoolEntry[]>();
  /** Places that are taken, per origin. A connection has a place from before it opens until its socket has closed. */
  private readonly places = new Map<string, number>();
  private totalPlaces = 0;
  private readonly waiters = new Set<Waiter>();
  private closed = false;
  private cleanupTimer: ReturnType<typeof setInterval> | undefined;

  /**
   * Create a new connection pool.
   *
   * @param {PoolOptions} [options] - Pool configuration.
   */
  constructor(options: PoolOptions = {}) {
    this.options = { ...DEFAULT_POOL_OPTIONS, ...options };
    this.cleanupTimer = setInterval(() => {
      this.evictIdle();
    }, 30_000);
    if (this.cleanupTimer.unref) {
      this.cleanupTimer.unref();
    }
  }

  /**
   * Get a connection for a request, or a place to open one. The request waits in line while the limits allow neither,
   * and while a matching HTTP/2 connection has no free stream. The limits count the connections of all keys.
   * The wait ends with an error when the signal aborts, the pool closes, or a timeout for the whole request passes.
   *
   * @param {string} origin - Origin key.
   * @param {string} connectionKey - Key of the options that the connection must have.
   * @param {Pick<NLcURLRequest, "timeout"|"signal">} [request] - Request that needs the connection.
   * @returns {Promise<PoolEntry|undefined>} An open connection. With `undefined`, the caller has a place: it opens a connection, adds it with {@link put}, and calls {@link freePlace} whether that worked or not.
   */
  acquire(origin: string, connectionKey: string, request: Pick<NLcURLRequest, "timeout" | "signal"> = {}): Promise<PoolEntry | undefined> {
    const { timeout, signal } = request;
    return new Promise((resolve, reject) => {
      if (this.closed) return reject(sessionClosed());
      if (signal?.aborted) return reject(new AbortError());

      let timer: ReturnType<typeof setTimeout> | undefined;
      const onAbort = () => waiter.reject(new AbortError());
      const leave = () => {
        this.waiters.delete(waiter);
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
      };
      const waiter: Waiter = {
        origin,
        connectionKey,
        resolve: (entry) => {
          leave();
          resolve(entry);
        },
        reject: (err) => {
          leave();
          reject(err);
        },
      };
      this.waiters.add(waiter);
      this.serveWaiters();
      if (!this.waiters.has(waiter)) return;

      const { ms, coversBody } = responseTimeout(timeout);
      if (coversBody) timer = setTimeout(() => waiter.reject(new TimeoutError("Timed out while waiting for a free connection", "total")), ms);
      signal?.addEventListener("abort", onAbort, { once: true });
    });
  }

  /**
   * Give back a place from {@link acquire}, after the connection was added or could not be opened.
   *
   * @param {string} origin - Origin key.
   */
  freePlace(origin: string): void {
    const left = this.places.get(origin)! - 1;
    if (left > 0) this.places.set(origin, left);
    else this.places.delete(origin);
    this.totalPlaces--;
    this.serveWaiters();
  }

  private takePlace(origin: string): void {
    this.places.set(origin, (this.places.get(origin) ?? 0) + 1);
    this.totalPlaces++;
  }

  /**
   * Get an available connection with the given key. An HTTP/2 connection without a free stream is the last choice.
   *
   * @param {string} origin - Origin to look up.
   * @param {string} connectionKey - Key of the options that the connection must have.
   * @returns {PoolEntry|undefined} A pool entry, or `undefined` if none is available.
   */
  get(origin: string, connectionKey: string): PoolEntry | undefined {
    const entries = this.connections.get(origin);
    if (!entries) return undefined;

    const now = Date.now();
    let full: PoolEntry | undefined;

    for (const entry of entries) {
      if (entry.connectionKey !== connectionKey) continue;

      if (entry.protocol === "h2" && !this.isExpired(entry, now)) {
        if (entry.retired || entry.h2Client?.isClosed) {
          continue;
        }
        entry.lastUsed = now;
        if (this.hasFreeStream(entry)) return entry;
        full ??= entry;
      }

      if (entry.protocol === "h1" && !entry.busy && entry.socket.writable && !this.isExpired(entry, now)) {
        entry.busy = true;
        entry.lastUsed = now;
        return entry;
      }
    }

    return full;
  }

  /**
   * Add a new connection to the pool. A closed pool closes the connection and throws.
   *
   * @param {string} origin - Origin key.
   * @param {string} connectionKey - Key of the options that the connection was opened with.
   * @param {TLSSocket} socket - TLS socket.
   * @param {"h1"|"h2"} protocol - Negotiated protocol.
   * @param {H2Profile} [h2Profile] - Optional HTTP/2 profile for h2 connections.
   * @param {Array<[string, string]>} [defaultHeaders] - Default headers for h2 connections.
   * @returns {PoolEntry} The created pool entry.
   */
  put(origin: string, connectionKey: string, socket: TLSSocket, protocol: "h1" | "h2", h2Profile?: H2Profile, defaultHeaders?: Array<[string, string]>): PoolEntry {
    if (this.closed) {
      socket.destroyTLS();
      throw sessionClosed();
    }

    const entry: PoolEntry = {
      origin,
      connectionKey,
      socket,
      protocol,
      createdAt: Date.now(),
      lastUsed: Date.now(),
      busy: protocol === "h1",
      pendingStreams: 0,
    };

    if (protocol === "h2") {
      entry.h2Client = new H2Client(socket as unknown as Duplex, h2Profile, defaultHeaders);
      entry.h2Client.onCapacityChange = () => this.release(entry);
    }

    let entries = this.connections.get(origin);
    if (!entries) {
      entries = [];
      this.connections.set(origin, entries);
    }

    entries.push(entry);
    this.takePlace(origin);
    socket.once("close", () => {
      this.remove(entry);
      this.freePlace(origin);
    });

    return entry;
  }

  /**
   * Note that a request has finished with a connection, and let waiting requests go on.
   *
   * @param {PoolEntry} entry - Pool entry to release.
   */
  release(entry: PoolEntry): void {
    entry.busy = false;
    entry.lastUsed = Date.now();
    if (entry.retired && !this.isBusy(entry)) this.remove(entry);
    this.serveWaiters();
  }

  /**
   * Take an HTTP/2 connection out of use after a failed request. Its other requests can still finish.
   *
   * @param {PoolEntry} entry - Pool entry to retire.
   */
  retire(entry: PoolEntry): void {
    entry.retired = true;
    if (!this.isBusy(entry)) this.remove(entry);
    this.serveWaiters();
  }

  /**
   * Remove a connection from the pool and destroy its socket. Its place is free when the socket has closed.
   *
   * @param {PoolEntry} entry - Pool entry to remove.
   */
  remove(entry: PoolEntry): void {
    const entries = this.connections.get(entry.origin);
    if (entries) {
      const idx = entries.indexOf(entry);
      if (idx >= 0) {
        entries.splice(idx, 1);
      }
      if (entries.length === 0) {
        this.connections.delete(entry.origin);
      }
    }
    entry.socket.destroyTLS();
  }

  /** Close all pooled connections, reject the requests that wait for one, and stop the cleanup timer. */
  close(): void {
    this.closed = true;
    if (this.cleanupTimer) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = undefined;
    }

    for (const waiter of this.waiters) waiter.reject(sessionClosed());
    for (const entry of this.allEntries()) {
      entry.h2Client?.destroy();
      this.remove(entry);
    }
  }

  /** Whether {@link close} was called. */
  get isClosed(): boolean {
    return this.closed;
  }

  /** Total number of connections across all origins. */
  get size(): number {
    return this.allEntries().length;
  }

  private allEntries(): PoolEntry[] {
    return [...this.connections.values()].flat();
  }

  private isBusy(entry: PoolEntry): boolean {
    return entry.busy || entry.pendingStreams > 0 || (entry.h2Client?.hasOpenStreams ?? false);
  }

  private hasFreeStream(entry: PoolEntry): boolean {
    return entry.h2Client!.freeStreams > entry.pendingStreams;
  }

  private isExpired(entry: PoolEntry, now: number): boolean {
    if (now - entry.createdAt > this.options.maxAge) return true;
    if (!this.isBusy(entry) && now - entry.lastUsed > this.options.idleTimeout) return true;
    return false;
  }

  private evictIdle(): void {
    const now = Date.now();
    for (const entry of this.allEntries()) {
      if (this.isExpired(entry, now) && !this.isBusy(entry)) this.remove(entry);
    }
  }

  /**
   * Give a connection, or a place to open one, to every request that can go on now. The oldest request comes first.
   * A request does not open another connection while a matching HTTP/2 connection only lacks a free stream.
   * When a limit is reached, an idle connection with any key closes to make room, and the request gets the place after that.
   */
  private serveWaiters(): void {
    for (const waiter of this.waiters) {
      const { origin } = waiter;
      const entry = this.get(origin, waiter.connectionKey);
      if (entry) {
        if (entry.h2Client) {
          if (!this.hasFreeStream(entry)) continue;
          entry.pendingStreams++;
        }
        waiter.resolve(entry);
        continue;
      }

      const originFull = (this.places.get(origin) ?? 0) >= this.options.maxConnectionsPerOrigin;
      if (!originFull && this.totalPlaces < this.options.maxTotalConnections) {
        this.takePlace(origin);
        waiter.resolve(undefined);
        continue;
      }

      const idle = this.oldestIdle(originFull ? (this.connections.get(origin) ?? []) : this.allEntries());
      if (!idle) continue;
      this.takePlace(origin);
      waiter.resolve(new Promise((resolve) => idle.socket.once("close", () => resolve(undefined))));
      this.remove(idle);
    }
  }

  private oldestIdle(entries: PoolEntry[]): PoolEntry | undefined {
    let oldest: PoolEntry | undefined;
    for (const entry of entries) {
      if (!this.isBusy(entry) && (!oldest || entry.lastUsed < oldest.lastUsed)) oldest = entry;
    }
    return oldest;
  }
}

/**
 * Create the error for a request of a closed session.
 *
 * @returns {NLcURLError} Error with the code `ERR_SESSION_CLOSED`.
 */
export function sessionClosed(): NLcURLError {
  return new NLcURLError("Session is closed", "ERR_SESSION_CLOSED");
}
