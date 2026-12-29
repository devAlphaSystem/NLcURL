/**
 * SSE client with automatic reconnection and Last-Event-ID tracking
 * per the WHATWG EventSource specification.
 * https://html.spec.whatwg.org/multipage/server-sent-events.html
 */
import { EventEmitter } from "node:events";
import type { Readable } from "node:stream";
import { StringDecoder } from "node:string_decoder";
import type { ServerSentEvent } from "../core/request.js";
import { toError } from "../core/errors.js";
import { assertPlainObject, MAX_TIMER_DELAY } from "../core/validation.js";
import { SSEParser } from "./parser.js";

/** Configuration for the SSE client. */
export interface SSEClientOptions {
  /** Additional headers to send with the request. */
  headers?: Record<string, string>;
  /** Initial retry delay in milliseconds (default: 3000). */
  retryMs?: number;
  /** Maximum number of reconnection attempts (default: Infinity). */
  maxRetries?: number;
  /** A function that performs the actual HTTP request, returning a readable stream. */
  fetch: (url: string, headers: Record<string, string>) => Promise<SSEFetchResult>;
}

export interface SSEFetchResult {
  status: number;
  headers: Record<string, string>;
  body: AsyncIterable<Buffer | string>;
}

/** Event map for {@link SSEClient}. */
export interface SSEClientEvents {
  event: [event: ServerSentEvent];
  open: [];
  error: [error: Error];
  close: [];
}

export type SSEClientState = "connecting" | "open" | "closed";

/**
 * Server-Sent Events client with automatic reconnection.
 *
 * Implements WHATWG EventSource behavior: reconnects on network errors,
 * sends Last-Event-ID header, respects retry field from server.
 */
export class SSEClient extends EventEmitter {
  public state: SSEClientState = "connecting";
  public readonly url: string;

  private lastEventId = "";
  private retryMs: number;
  private maxRetries: number;
  private retryCount = 0;
  private headers: Record<string, string>;
  private fetchFn: SSEClientOptions["fetch"];
  private aborted = false;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private body: SSEFetchResult["body"] | null = null;

  constructor(url: string, options: SSEClientOptions) {
    super();
    if (options.headers) assertPlainObject(options.headers, "headers");
    this.url = url;
    this.retryMs = options.retryMs ?? 3000;
    this.maxRetries = options.maxRetries ?? Infinity;
    this.headers = options.headers ?? {};
    this.fetchFn = options.fetch;
    this.connect();
  }

  /** Close the SSE connection and stop reconnecting. No event follows the "close" event. */
  close(): void {
    if (this.aborted) return;
    this.aborted = true;
    this.state = "closed";
    this.destroyBody();
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    this.emit("close");
  }

  /** Close from inside connect(). An exception of a "close" listener is thrown outside its error handling, so that it is reported. */
  private closeItself(): void {
    try {
      this.close();
    } catch (err) {
      setImmediate(() => {
        throw err;
      });
    }
  }

  /** Close the connection of the current response, if its body is a stream. */
  private destroyBody(): void {
    (this.body as Partial<Readable> | null)?.destroy?.();
  }

  private async connect(): Promise<void> {
    if (this.aborted) return;

    const reqHeaders: Record<string, string> = {
      ...this.headers,
      accept: "text/event-stream",
      "cache-control": "no-cache",
    };
    let waitingForData = false;
    if (this.lastEventId) {
      reqHeaders["last-event-id"] = this.lastEventId;
    }

    try {
      const result = await this.fetchFn(this.url, reqHeaders);
      this.body = result.body;
      if (this.aborted) {
        this.destroyBody();
        return;
      }

      if (result.status !== 200) {
        this.destroyBody();
        const err = new Error(`SSE connection failed with status ${result.status}`);
        this.emit("error", err);
        if (result.status === 204 || (result.status >= 400 && result.status < 500 && result.status !== 408 && result.status !== 429)) {
          this.closeItself();
          return;
        }
        this.scheduleReconnect();
        return;
      }

      this.state = "open";
      this.retryCount = 0;
      this.emit("open");

      const parser = new SSEParser();
      const decoder = new StringDecoder("utf8");

      waitingForData = true;
      for await (const chunk of result.body) {
        waitingForData = false;
        if (this.aborted) return;
        const text = typeof chunk === "string" ? chunk : decoder.write(chunk);
        parser.feed(text);

        let event: ServerSentEvent | null;
        while (!this.aborted && (event = parser.pull()) !== null) {
          if (event.id) this.lastEventId = event.id;
          if (event.retry !== undefined) this.retryMs = event.retry;
          this.emit("event", event);
        }
        waitingForData = true;
      }
      waitingForData = false;

      parser.feed(decoder.end());
      parser.flush();
      let event: ServerSentEvent | null;
      while (!this.aborted && (event = parser.pull()) !== null) {
        if (event.id) this.lastEventId = event.id;
        this.emit("event", event);
      }

      if (!this.aborted) {
        this.scheduleReconnect();
      }
    } catch (err) {
      if (this.aborted) return;
      if (!waitingForData || this.listenerCount("error") > 0) {
        this.emit("error", toError(err));
      }
      this.scheduleReconnect();
    }
  }

  private scheduleReconnect(): void {
    if (this.aborted) return;
    this.retryCount++;
    if (this.retryCount > this.maxRetries) {
      this.closeItself();
      return;
    }
    this.state = "connecting";
    const delay = Math.min(this.retryMs, MAX_TIMER_DELAY);
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.connect();
    }, delay);
  }
}
