import type { Duplex, PassThrough, Readable } from "node:stream";
import type { NLcURLRequest, RequestTimings } from "../../core/request.js";
import { NLcURLResponse } from "../../core/response.js";
import { AbortError, HTTPError, TimeoutError, ProtocolError } from "../../core/errors.js";
import { validateHeaderValue } from "../../core/validation.js";
import { decompressBody } from "../../utils/encoding.js";
import type { H2Profile } from "../../fingerprints/types.js";
import { HPACKEncoder, HPACKDecoder } from "./hpack.js";
import { readFrame, writeFrame, buildSettingsFrame, buildWindowUpdateFrame, buildHeadersFrame, buildDataFrame, buildPingFrame, buildGoawayFrame, buildRstStreamFrame, H2_PREFACE, FrameType, Flags, ErrorCode, type H2Frame } from "./frames.js";
import { serializeBody, defaultContentType } from "../h1/encoder.js";
import { createBodyStream, readableBody, responseTimeout } from "../body-stream.js";

/** The server said with GOAWAY that it has not processed the request, so it is safe to send it again. */
export class UnprocessedStreamError extends ProtocolError {}

interface H2Stream {
  id: number;
  request: NLcURLRequest;
  responseHeaders: Map<string, string>;
  responseRawHeaders: Array<[string, string]>;
  status: number;
  dataChunks: Buffer[];
  endStream: boolean;
  resolve: (resp: NLcURLResponse) => void;
  reject: (err: Error) => void;
  timings: Partial<RequestTimings>;
  timer?: ReturnType<typeof setTimeout>;
  onAbort?: () => void;
  bodyStream?: PassThrough;
  responseResolved?: boolean;
  sendTimestamp: number;
}

const DEFAULT_INITIAL_WINDOW_SIZE = 65535;

const WINDOW_UPDATE_THRESHOLD_RATIO = 0.5;

/** HTTP/2 multiplexing client over a single TLS connection. */
export class H2Client {
  private readonly stream: Duplex;
  private readonly encoder: HPACKEncoder;
  private readonly decoder: HPACKDecoder;
  private readonly h2Profile: H2Profile | undefined;
  private readonly defaultHeaders: Array<[string, string]>;

  private nextStreamId = 1;
  private streams = new Map<number, H2Stream>();
  private readBuffer: Buffer = Buffer.alloc(0);
  private prefaceSent = false;
  private _closed = false;
  private _goawayReceived = false;

  private connectionRecvWindow = DEFAULT_INITIAL_WINDOW_SIZE;
  private initialStreamRecvWindow = DEFAULT_INITIAL_WINDOW_SIZE;
  private streamRecvWindows = new Map<number, number>();

  private serverMaxConcurrentStreams = Infinity;
  private settingsReceived = false;
  private serverMaxFrameSize = 16384;
  private localMaxFrameSize = 16384;
  private serverMaxHeaderListSize = Infinity;

  private connectionSendWindow = DEFAULT_INITIAL_WINDOW_SIZE;
  private initialStreamSendWindow = DEFAULT_INITIAL_WINDOW_SIZE;

  private streamSendWindows = new Map<number, number>();
  private pendingSendData = new Map<number, { data: Buffer; endStream: boolean; resolve: () => void }[]>();

  private rstStreamTimestamps: number[] = [];
  private static readonly RST_STREAM_MAX_PER_SECOND = 100;

  private pendingHeaderStreamId: number | null = null;
  private pendingHeaderBlock: Buffer | null = null;
  private pendingHeaderFlags: number = 0;

  /** Callback invoked when the connection is closed. */
  onClose?: () => void;

  /** Callback invoked when {@link freeStreams} or {@link isClosed} may have changed: after a stream, SETTINGS or GOAWAY. */
  onCapacityChange?: () => void;

  /**
   * Create a new HTTP/2 client.
   *
   * @param {Duplex} stream - Underlying duplex stream.
   * @param {H2Profile} [h2Profile] - HTTP/2 fingerprint profile.
   * @param {Array<[string, string]>} [defaultHeaders] - Default headers for every request.
   */
  constructor(stream: Duplex, h2Profile?: H2Profile, defaultHeaders: Array<[string, string]> = []) {
    this.stream = stream;
    this.encoder = new HPACKEncoder();
    this.decoder = new HPACKDecoder();
    this.h2Profile = h2Profile;
    this.defaultHeaders = defaultHeaders;

    stream.on("data", (chunk: Buffer) => {
      this.onData(chunk);
    });
    stream.once("error", (err) => {
      this.handleError(err);
    });
    stream.once("close", () => {
      this.handleClose();
    });
  }

  /** Whether the connection takes no new requests, because it has closed or the server sent GOAWAY. */
  get isClosed(): boolean {
    return this._closed || this._goawayReceived;
  }

  /** Whether any request is still waiting for the end of its response. */
  get hasOpenStreams(): boolean {
    return this.streams.size > 0;
  }

  /** Number of requests that the server accepts now. Until its SETTINGS arrive, only one, because a server refuses the streams above its limit. */
  get freeStreams(): number {
    return (this.settingsReceived ? this.serverMaxConcurrentStreams : 1) - this.streams.size;
  }

  /** Send the HTTP/2 connection preface and initial SETTINGS. */
  sendPreface(): void {
    if (this.prefaceSent) return;
    this.prefaceSent = true;

    this.write(H2_PREFACE);

    if (this.h2Profile) {
      this.write(buildSettingsFrame(this.h2Profile.settings));

      for (const s of this.h2Profile.settings) {
        if (s.id === 4) this.initialStreamRecvWindow = s.value;
        if (s.id === 5) this.localMaxFrameSize = s.value;
      }

      if (this.h2Profile.windowUpdate > 0) {
        this.connectionRecvWindow = DEFAULT_INITIAL_WINDOW_SIZE + this.h2Profile.windowUpdate;
        this.write(buildWindowUpdateFrame(0, this.h2Profile.windowUpdate));
      }

      if (this.h2Profile.priorityFrames) {
        for (const pf of this.h2Profile.priorityFrames) {
          const payload = Buffer.allocUnsafe(5);
          let dep = pf.dependsOn & 0x7fffffff;
          if (pf.exclusive) dep |= 0x80000000;
          payload.writeUInt32BE(dep >>> 0, 0);
          payload[4] = (pf.weight - 1) & 0xff;
          this.write(
            writeFrame({
              type: FrameType.PRIORITY,
              flags: 0,
              streamId: pf.streamId,
              payload,
            }),
          );
        }
      }
    } else {
      this.initialStreamRecvWindow = 6291456;
      this.write(
        buildSettingsFrame([
          { id: 1, value: 65536 },
          { id: 2, value: 0 },
          { id: 4, value: 6291456 },
          { id: 6, value: 262144 },
        ]),
      );
      this.connectionRecvWindow = DEFAULT_INITIAL_WINDOW_SIZE + 15663105;
      this.write(buildWindowUpdateFrame(0, 15663105));
    }
  }

  /**
   * Send a request and buffer the entire response.
   *
   * @param {NLcURLRequest} req - Request to send.
   * @param {Partial<RequestTimings>} [timings] - Partial timings object to populate.
   * @returns {Promise<NLcURLResponse>} Buffered HTTP response.
   */
  async request(req: NLcURLRequest, timings: Partial<RequestTimings> = {}): Promise<NLcURLResponse> {
    if (this.isClosed) {
      throw new ProtocolError("HTTP/2 connection is closed");
    }

    if (!this.prefaceSent) this.sendPreface();

    const headers = this.buildRequestHeaders(req);
    const bodyBuf = serializeBody(req.body ?? null);

    const streamId = this.nextStreamId;
    if (streamId > 0x7fffffff) {
      throw new ProtocolError("HTTP/2 stream ID exhausted; open a new connection");
    }
    this.nextStreamId += 2;

    return new Promise<NLcURLResponse>((resolve, reject) => {
      const h2stream: H2Stream = {
        id: streamId,
        request: req,
        responseHeaders: new Map(),
        responseRawHeaders: [],
        status: 0,
        dataChunks: [],
        endStream: false,
        resolve,
        reject,
        timings,
        sendTimestamp: Date.now(),
      };

      this.streams.set(streamId, h2stream);
      this.streamRecvWindows.set(streamId, this.initialStreamRecvWindow);
      this.streamSendWindows.set(streamId, this.initialStreamSendWindow);

      const headerBlock = this.encoder.encode(headers);

      this.write(buildHeadersFrame(streamId, headerBlock, bodyBuf.length === 0, true));

      if (bodyBuf.length > 0) {
        this.sendDataWithFlowControl(streamId, bodyBuf, true);
      }

      this.watchLimits(h2stream);
    });
  }

  /**
   * Send a request and return a streaming response.
   *
   * @param {NLcURLRequest} req - Request to send.
   * @param {Partial<RequestTimings>} [timings] - Partial timings object to populate.
   * @returns {Promise<NLcURLResponse>} HTTP response with a readable body stream.
   */
  async streamRequest(req: NLcURLRequest, timings: Partial<RequestTimings> = {}): Promise<NLcURLResponse> {
    if (this.isClosed) {
      throw new ProtocolError("HTTP/2 connection is closed");
    }

    if (!this.prefaceSent) this.sendPreface();

    const headers = this.buildRequestHeaders(req);
    const bodyBuf = serializeBody(req.body ?? null);

    const streamId = this.nextStreamId;
    if (streamId > 0x7fffffff) {
      throw new ProtocolError("HTTP/2 stream ID exhausted; open a new connection");
    }
    this.nextStreamId += 2;

    return new Promise<NLcURLResponse>((resolve, reject) => {
      const bodyStream = createBodyStream();

      const h2stream: H2Stream = {
        id: streamId,
        request: req,
        responseHeaders: new Map(),
        responseRawHeaders: [],
        status: 0,
        dataChunks: [],
        endStream: false,
        resolve: (_resp: NLcURLResponse) => {},
        reject: (err: Error) => {
          bodyStream.destroy(err);
          reject(err);
        },
        timings,
        bodyStream,
        sendTimestamp: Date.now(),
      };

      this.streams.set(streamId, h2stream);
      this.streamRecvWindows.set(streamId, this.initialStreamRecvWindow);
      this.streamSendWindows.set(streamId, this.initialStreamSendWindow);

      const headerBlock = this.encoder.encode(headers);

      this.write(buildHeadersFrame(streamId, headerBlock, bodyBuf.length === 0, true));

      if (bodyBuf.length > 0) {
        this.sendDataWithFlowControl(streamId, bodyBuf, true);
      }

      h2stream.resolve = (resp: NLcURLResponse) => {
        resolve(resp);
      };

      this.watchLimits(h2stream);
    });
  }

  /** Gracefully close the connection by sending a GOAWAY frame. */
  close(): void {
    if (this._closed) return;
    this._closed = true;
    for (const [, s] of this.streams) {
      this.unwatchLimits(s);
      s.reject(new ProtocolError("HTTP/2 connection closed", 0));
    }
    this.streams.clear();
    this.streamRecvWindows.clear();
    this.streamSendWindows.clear();
    this.pendingSendData.clear();
    this.write(buildGoawayFrame(0, 0));
    this.stream.end();
    this.onClose?.();
  }

  /** Immediately destroy the underlying stream. */
  destroy(): void {
    this.fail(new ProtocolError("HTTP/2 connection destroyed"));
  }

  /** Destroy the connection and reject every open request with the error. */
  private fail(err: Error): void {
    this._closed = true;
    this.stream.destroy();
    for (const [, s] of this.streams) {
      this.unwatchLimits(s);
      s.reject(err);
    }
    this.streams.clear();
    this.streamRecvWindows.clear();
    this.streamSendWindows.clear();
    this.pendingSendData.clear();
    this.onClose?.();
  }

  /** Connection-specific headers forbidden on HTTP/2 (RFC 9113 §8.2.2). */
  private static readonly H2_FORBIDDEN_HEADERS = new Set(["transfer-encoding", "connection", "keep-alive", "upgrade", "proxy-connection", "te"]);

  private buildRequestHeaders(req: NLcURLRequest): Array<[string, string]> {
    const url = new URL(req.url);
    const authority = url.port ? `${url.hostname}:${url.port}` : url.hostname;
    const path = url.pathname + url.search;

    const order = this.h2Profile?.pseudoHeaderOrder ?? [":method", ":authority", ":scheme", ":path"];

    const pseudoMap: Record<string, string> = {
      ":method": req.method ?? "GET",
      ":authority": authority,
      ":scheme": url.protocol.replace(":", ""),
      ":path": path || "/",
    };

    const headers: Array<[string, string]> = [];

    for (const ph of order) {
      const v = pseudoMap[ph];
      if (v !== undefined) {
        headers.push([ph, v]);
      }
    }

    const seen = new Set<string>(order);
    const reqLower = new Map<string, string>();
    if (req.headers) {
      for (const [k, v] of Object.entries(req.headers)) {
        const lower = k.toLowerCase();
        if (H2Client.H2_FORBIDDEN_HEADERS.has(lower)) continue;
        reqLower.set(lower, v);
      }
    }

    for (const [k, v] of this.defaultHeaders) {
      const lower = k.toLowerCase();
      if (!seen.has(lower) && !H2Client.H2_FORBIDDEN_HEADERS.has(lower)) {
        seen.add(lower);
        headers.push([lower, reqLower.get(lower) ?? v]);
        reqLower.delete(lower);
      }
    }

    for (const [lower, v] of reqLower) {
      if (!seen.has(lower)) {
        seen.add(lower);
        headers.push([lower, v]);
      }
    }

    const contentType = defaultContentType(req.body ?? null);
    if (contentType && !seen.has("content-type")) {
      headers.push(["content-type", contentType]);
    }

    for (const [name, value] of headers) {
      if (!name.startsWith(":")) validateHeaderValue(name, value);
    }

    if (this.serverMaxHeaderListSize !== Infinity) {
      let totalSize = 0;
      for (const [name, value] of headers) {
        totalSize += name.length + value.length + 32;
      }
      if (totalSize > this.serverMaxHeaderListSize) {
        throw new ProtocolError(`Header list size (${totalSize}) exceeds server MAX_HEADER_LIST_SIZE (${this.serverMaxHeaderListSize})`);
      }
    }

    return headers;
  }

  private write(data: Buffer): void {
    if (!this._closed) {
      this.stream.write(data);
    }
  }

  private onData(chunk: Buffer): void {
    if (this.readBuffer.length === 0) {
      this.readBuffer = chunk;
    } else {
      this.readBuffer = Buffer.concat([this.readBuffer, chunk]);
    }
    try {
      this.processFrames();
    } catch (err) {
      if (!(err instanceof ProtocolError)) throw err;
      this.fail(err);
    }
  }

  private processFrames(): void {
    while (true) {
      const result = readFrame(this.readBuffer, 0, this.localMaxFrameSize);
      if (!result) break;

      this.readBuffer = this.readBuffer.subarray(result.bytesRead);
      this.handleFrame(result.frame);
    }
  }

  private handleFrame(frame: H2Frame): void {
    if (this.pendingHeaderStreamId !== null && frame.type !== FrameType.CONTINUATION) {
      this._closed = true;
      this.write(buildGoawayFrame(0, 1));
      for (const [, s] of this.streams) {
        this.unwatchLimits(s);
        s.reject(new ProtocolError("Protocol error: expected CONTINUATION frame", 1));
      }
      this.streams.clear();
      this.onClose?.();
      return;
    }

    switch (frame.type) {
      case FrameType.SETTINGS:
        if (!(frame.flags & Flags.ACK)) {
          this.applyServerSettings(frame.payload);
          this.settingsReceived = true;
          this.write(buildSettingsFrame([], true));
          this.flushPendingSendData(0);
          this.onCapacityChange?.();
        }
        break;

      case FrameType.HEADERS: {
        let headerPayload = frame.payload;
        if (frame.flags & Flags.PADDED) {
          if (headerPayload.length < 1) {
            throw new ProtocolError("HEADERS frame with PADDED flag but no pad length", ErrorCode.PROTOCOL_ERROR);
          }
          const padLength = headerPayload[0]!;
          if (padLength >= headerPayload.length) {
            throw new ProtocolError("HEADERS pad length exceeds payload", ErrorCode.PROTOCOL_ERROR);
          }
          headerPayload = headerPayload.subarray(1, headerPayload.length - padLength);
        }

        if (frame.flags & Flags.PRIORITY) {
          if (headerPayload.length < 5) {
            throw new ProtocolError("HEADERS frame with PRIORITY but insufficient data", ErrorCode.PROTOCOL_ERROR);
          }
          headerPayload = headerPayload.subarray(5);
        }

        if (!(frame.flags & Flags.END_HEADERS)) {
          this.pendingHeaderStreamId = frame.streamId;
          this.pendingHeaderBlock = Buffer.from(headerPayload);
          this.pendingHeaderFlags = frame.flags;
          break;
        }

        this.processHeaderBlock(frame.streamId, headerPayload, frame.flags);
        break;
      }

      case FrameType.CONTINUATION: {
        if (this.pendingHeaderStreamId === null || frame.streamId !== this.pendingHeaderStreamId) {
          this._closed = true;
          this.write(buildGoawayFrame(0, 1));
          for (const [, s] of this.streams) {
            this.unwatchLimits(s);
            s.reject(new ProtocolError("Protocol error: unexpected CONTINUATION frame", 1));
          }
          this.streams.clear();
          this.streamRecvWindows.clear();
          this.streamSendWindows.clear();
          this.pendingSendData.clear();
          this.onClose?.();
          return;
        }

        this.pendingHeaderBlock = Buffer.concat([this.pendingHeaderBlock!, frame.payload]);

        if (this.pendingHeaderBlock.length > 1024 * 1024) {
          this._closed = true;
          this.write(buildGoawayFrame(0, 6));
          for (const [, s] of this.streams) {
            this.unwatchLimits(s);
            s.reject(new ProtocolError("CONTINUATION header block too large", 6));
          }
          this.streams.clear();
          this.onClose?.();
          return;
        }

        if (frame.flags & Flags.END_HEADERS) {
          const headerBlock = this.pendingHeaderBlock;
          const flags = this.pendingHeaderFlags;
          this.pendingHeaderStreamId = null;
          this.pendingHeaderBlock = null;
          this.pendingHeaderFlags = 0;

          this.processHeaderBlock(frame.streamId, headerBlock, flags);
        }
        break;
      }

      case FrameType.DATA: {
        this.consumeRecvWindow(frame.streamId, frame.payload.length);

        const s = this.streams.get(frame.streamId);
        if (!s) break;

        let dataPayload = frame.payload;
        if (frame.flags & Flags.PADDED) {
          if (dataPayload.length < 1) {
            s.reject(new ProtocolError("DATA frame with PADDED flag but no pad length"));
            this.removeStream(s);
            break;
          }
          const padLength = dataPayload[0]!;
          if (padLength >= dataPayload.length) {
            s.reject(new ProtocolError("DATA pad length exceeds payload"));
            this.removeStream(s);
            break;
          }
          dataPayload = dataPayload.subarray(1, dataPayload.length - padLength);
        }

        const data = Buffer.from(dataPayload);
        if (s.bodyStream) {
          s.bodyStream.write(data);
        } else {
          s.dataChunks.push(data);
        }

        if (frame.flags & Flags.END_STREAM) {
          void this.finalizeStream(s);
        }
        break;
      }

      case FrameType.RST_STREAM: {
        requireLength(frame, "RST_STREAM", frame.payload.length === 4);
        const now = Date.now();
        this.rstStreamTimestamps.push(now);
        while (this.rstStreamTimestamps.length > 0 && this.rstStreamTimestamps[0]! < now - 1000) {
          this.rstStreamTimestamps.shift();
        }
        if (this.rstStreamTimestamps.length > H2Client.RST_STREAM_MAX_PER_SECOND) {
          this._closed = true;
          this.write(buildGoawayFrame(0, 11));
          for (const [, s] of this.streams) {
            this.unwatchLimits(s);
            s.reject(new ProtocolError("RST_STREAM flood detected (ENHANCE_YOUR_CALM)", 11));
          }
          this.streams.clear();
          this.streamRecvWindows.clear();
          this.streamSendWindows.clear();
          this.pendingSendData.clear();
          this.onClose?.();
          return;
        }

        const s = this.streams.get(frame.streamId);
        if (s) {
          this.removeStream(s);
          const errorCode = frame.payload.readUInt32BE(0);
          const err = new ProtocolError(`HTTP/2 stream reset: error code ${errorCode}`, errorCode);
          s.reject(err);
          this.checkGoawayDrain();
        }
        break;
      }

      case FrameType.PING:
        if (!(frame.flags & Flags.ACK)) {
          this.write(buildPingFrame(frame.payload, true));
        }
        break;

      case FrameType.PUSH_PROMISE:
        this.write(buildGoawayFrame(0, 1));
        this._closed = true;
        for (const [, s] of this.streams) {
          this.unwatchLimits(s);
          s.reject(new ProtocolError("Server sent PUSH_PROMISE after ENABLE_PUSH=0", 1));
        }
        this.streams.clear();
        this.onClose?.();
        break;

      case FrameType.GOAWAY: {
        requireLength(frame, "GOAWAY", frame.payload.length >= 8);
        this._goawayReceived = true;
        const lastStreamId = frame.payload.readUInt32BE(0) & 0x7fffffff;
        const errorCode = frame.payload.readUInt32BE(4);
        for (const [id, s] of this.streams) {
          if (id > lastStreamId) {
            if (errorCode !== 0) {
              s.reject(new ProtocolError(`HTTP/2 GOAWAY: error code ${errorCode}`, errorCode));
            } else {
              s.reject(new UnprocessedStreamError("HTTP/2 GOAWAY: graceful shutdown", 0));
            }
            this.removeStream(s);
          }
        }
        if (this.streams.size === 0) {
          this.onClose?.();
        }
        this.onCapacityChange?.();
        break;
      }

      case FrameType.WINDOW_UPDATE: {
        requireLength(frame, "WINDOW_UPDATE", frame.payload.length === 4);
        const increment = frame.payload.readUInt32BE(0) & 0x7fffffff;
        if (increment === 0) {
          if (frame.streamId === 0) {
            this._closed = true;
            this.write(buildGoawayFrame(0, 1));
            this.onClose?.();
          } else {
            this.write(buildRstStreamFrame(frame.streamId, 1));
          }
          break;
        }

        if (frame.streamId === 0) {
          const newWindow = this.connectionSendWindow + increment;
          if (newWindow > 0x7fffffff) {
            this._closed = true;
            this.write(buildGoawayFrame(0, 3));
            this.onClose?.();
            break;
          }
          this.connectionSendWindow = newWindow;
        } else {
          const current = this.streamSendWindows.get(frame.streamId) ?? this.initialStreamSendWindow;
          const newWindow = current + increment;
          if (newWindow > 0x7fffffff) {
            this.write(buildRstStreamFrame(frame.streamId, 3));
            break;
          }
          this.streamSendWindows.set(frame.streamId, newWindow);
        }
        this.flushPendingSendData(frame.streamId);
        break;
      }
    }
  }

  private processHeaderBlock(streamId: number, headerBlock: Buffer, flags: number): void {
    let headers: Array<[string, string]>;
    try {
      headers = this.decoder.decode(headerBlock);
    } catch (err) {
      throw new ProtocolError(`Invalid HTTP/2 header block: ${(err as Error).message}`, ErrorCode.COMPRESSION_ERROR, err as Error);
    }

    const s = this.streams.get(streamId);
    if (!s) return;

    const informational = headers.some(([name, value]) => name === ":status" && /^1\d\d$/.test(value));
    if (informational && !(flags & Flags.END_STREAM)) return;

    if (s.status === 0) {
      s.timings.firstByte = Date.now() - s.sendTimestamp;
    }

    const ALLOWED_RESPONSE_PSEUDOS = new Set([":status"]);
    let statusSeen = false;

    for (const [name, value] of headers) {
      if (name.startsWith(":")) {
        if (!ALLOWED_RESPONSE_PSEUDOS.has(name)) {
          this.write(buildRstStreamFrame(s.id, 1));
          s.reject(new ProtocolError(`Unknown response pseudo-header: ${name}`));
          this.removeStream(s);
          return;
        }
        if (name === ":status") {
          if (statusSeen) {
            this.write(buildRstStreamFrame(s.id, 1));
            s.reject(new ProtocolError("Duplicate :status pseudo-header"));
            this.removeStream(s);
            return;
          }
          statusSeen = true;
          s.status = parseInt(value, 10);
        }
      }
      s.responseRawHeaders.push([name, value]);
      const existing = s.responseHeaders.get(name);
      if (existing !== undefined) {
        const sep = name === "set-cookie" ? "; " : ", ";
        s.responseHeaders.set(name, existing + sep + value);
      } else {
        s.responseHeaders.set(name, value);
      }
    }

    if (!statusSeen && s.status === 0) {
      this.write(buildRstStreamFrame(s.id, 1));
      s.reject(new ProtocolError("Missing required :status pseudo-header"));
      this.removeStream(s);
      return;
    }

    if (flags & Flags.END_STREAM) {
      void this.finalizeStream(s);
    } else if (s.bodyStream && s.status > 0) {
      this.resolveStreamingResponse(s);
    }
  }

  private resolveStreamingResponse(s: H2Stream): void {
    if (s.responseResolved) return;
    s.responseResolved = true;

    if (!responseTimeout(s.request.timeout).coversBody) clearTimeout(s.timer);
    const responseHeaders: Record<string, string> = {};
    for (const [k, v] of s.responseHeaders) {
      if (!k.startsWith(":")) {
        responseHeaders[k] = v;
      }
    }

    const encoding = s.responseHeaders.get("content-encoding");
    let outputStream: Readable;
    try {
      outputStream = readableBody(s.bodyStream!, encoding);
    } catch (err) {
      this.write(buildRstStreamFrame(s.id, 8));
      this.removeStream(s);
      s.reject(err as Error);
      return;
    }
    outputStream.once("close", () => this.cancelStream(s, new HTTPError("Response body was closed", 0)));
    const response = new NLcURLResponse({
      status: s.status,
      statusText: "",
      headers: responseHeaders,
      rawHeaders: s.responseRawHeaders.filter(([k]) => !k.startsWith(":")),
      rawBody: Buffer.alloc(0),
      body: outputStream,
      httpVersion: "h2",
      url: s.request.url,
      redirectCount: 0,
      timings: {
        dns: s.timings.dns ?? 0,
        connect: s.timings.connect ?? 0,
        tls: s.timings.tls ?? 0,
        firstByte: s.timings.firstByte ?? 0,
        total: 0,
      },
      request: {
        url: s.request.url,
        method: s.request.method ?? "GET",
        headers: s.request.headers ?? {},
      },
    });

    s.resolve(response);
  }

  /** Cancel the request when its time limit passes or its signal aborts. Both also end a streamed body. */
  private watchLimits(s: H2Stream): void {
    const { ms } = responseTimeout(s.request.timeout);
    if (ms > 0) s.timer = setTimeout(() => this.cancelStream(s, new TimeoutError("HTTP/2 request timed out", "response")), ms);
    s.onAbort = () => this.cancelStream(s, new AbortError());
    s.request.signal?.addEventListener("abort", s.onAbort, { once: true });
  }

  /** Fail a request that is still open, and tell the server to stop. */
  private cancelStream(s: H2Stream, err: Error): void {
    if (!this.streams.has(s.id)) return;
    this.write(buildRstStreamFrame(s.id, ErrorCode.CANCEL));
    this.removeStream(s);
    s.reject(err);
    this.checkGoawayDrain();
  }

  /** Clear the timer and the abort listener from {@link watchLimits}. */
  private unwatchLimits(s: H2Stream): void {
    clearTimeout(s.timer);
    if (s.onAbort) s.request.signal?.removeEventListener("abort", s.onAbort);
  }

  private removeStream(s: H2Stream): void {
    this.unwatchLimits(s);
    this.streams.delete(s.id);
    this.streamRecvWindows.delete(s.id);
    this.streamSendWindows.delete(s.id);
    this.pendingSendData.delete(s.id);
    this.onCapacityChange?.();
  }

  private async finalizeStream(s: H2Stream): Promise<void> {
    this.removeStream(s);

    if (s.bodyStream) {
      if (s.status > 0) {
        this.resolveStreamingResponse(s);
      }
      s.bodyStream.end();
      this.checkGoawayDrain();
      return;
    }

    const rawBody = Buffer.concat(s.dataChunks);
    const encoding = s.responseHeaders.get("content-encoding");
    let body: Buffer;
    try {
      body = encoding ? await decompressBody(rawBody, encoding) : rawBody;
    } catch (err) {
      s.reject(err as Error);
      this.checkGoawayDrain();
      return;
    }

    const responseHeaders: Record<string, string> = {};
    for (const [k, v] of s.responseHeaders) {
      if (!k.startsWith(":")) {
        responseHeaders[k] = v;
      }
    }

    const response = new NLcURLResponse({
      status: s.status,
      statusText: "",
      headers: responseHeaders,
      rawHeaders: s.responseRawHeaders.filter(([k]) => !k.startsWith(":")),
      rawBody: body,
      httpVersion: "h2",
      url: s.request.url,
      redirectCount: 0,
      timings: {
        dns: s.timings.dns ?? 0,
        connect: s.timings.connect ?? 0,
        tls: s.timings.tls ?? 0,
        firstByte: s.timings.firstByte ?? 0,
        total: 0,
      },
      request: {
        url: s.request.url,
        method: s.request.method ?? "GET",
        headers: s.request.headers ?? {},
      },
    });

    s.resolve(response);
    this.checkGoawayDrain();
  }

  private checkGoawayDrain(): void {
    if (this._goawayReceived && this.streams.size === 0) {
      this.onClose?.();
    }
  }

  private applyServerSettings(payload: Buffer): void {
    for (let i = 0; i + 6 <= payload.length; i += 6) {
      const id = payload.readUInt16BE(i);
      const value = payload.readUInt32BE(i + 2);
      switch (id) {
        case 1:
          this.decoder.setMaxTableSize(value);
          break;
        case 2:
          break;
        case 3:
          this.serverMaxConcurrentStreams = value;
          break;
        case 4:
          {
            if (value > 0x7fffffff) {
              this._closed = true;
              this.write(buildGoawayFrame(0, 1));
              this.onClose?.();
              return;
            }
            const sendDelta = value - this.initialStreamSendWindow;
            this.initialStreamSendWindow = value;
            for (const [streamId, win] of this.streamSendWindows) {
              this.streamSendWindows.set(streamId, win + sendDelta);
            }
          }
          break;
        case 5:
          if (value < 16384 || value > 16777215) {
            this._closed = true;
            this.write(buildGoawayFrame(0, 1));
            this.onClose?.();
            return;
          }
          this.serverMaxFrameSize = value;
          break;
        case 6:
          this.serverMaxHeaderListSize = value;
          break;
      }
    }
  }

  private consumeRecvWindow(streamId: number, length: number): void {
    this.connectionRecvWindow -= length;
    const connMax = this.h2Profile ? DEFAULT_INITIAL_WINDOW_SIZE + (this.h2Profile.windowUpdate || 0) : DEFAULT_INITIAL_WINDOW_SIZE + 15663105;
    const connThreshold = Math.floor(connMax * WINDOW_UPDATE_THRESHOLD_RATIO);
    if (this.connectionRecvWindow < connThreshold) {
      const increment = connMax - this.connectionRecvWindow;
      this.connectionRecvWindow += increment;
      this.write(buildWindowUpdateFrame(0, increment));
    }

    const streamWin = this.streamRecvWindows.get(streamId);
    if (streamWin !== undefined) {
      const newWin = streamWin - length;
      const streamThreshold = Math.floor(this.initialStreamRecvWindow * WINDOW_UPDATE_THRESHOLD_RATIO);
      if (newWin < streamThreshold) {
        const increment = this.initialStreamRecvWindow - newWin;
        this.streamRecvWindows.set(streamId, newWin + increment);
        this.write(buildWindowUpdateFrame(streamId, increment));
      } else {
        this.streamRecvWindows.set(streamId, newWin);
      }
    }
  }

  private handleError(err: Error): void {
    for (const [, s] of this.streams) {
      this.unwatchLimits(s);
      s.reject(new HTTPError(err.message, 0));
    }
    this.streams.clear();
    this.streamRecvWindows.clear();
    this.streamSendWindows.clear();
    this.pendingSendData.clear();
    this._closed = true;
    this.onClose?.();
  }

  private handleClose(): void {
    for (const [, s] of this.streams) {
      this.unwatchLimits(s);
      s.reject(new HTTPError("HTTP/2 connection closed", 0));
    }
    this.streams.clear();
    this.streamRecvWindows.clear();
    this.streamSendWindows.clear();
    this.pendingSendData.clear();
    this._closed = true;
    this.onClose?.();
  }

  private sendDataWithFlowControl(streamId: number, data: Buffer, endStream: boolean): void {
    let offset = 0;
    while (offset < data.length) {
      const streamWin = this.streamSendWindows.get(streamId) ?? this.initialStreamSendWindow;
      const maxSend = Math.min(this.connectionSendWindow, streamWin, this.serverMaxFrameSize);

      if (maxSend <= 0) {
        const remaining = data.subarray(offset);
        const pending = this.pendingSendData.get(streamId) ?? [];
        pending.push({ data: remaining, endStream, resolve: () => {} });
        this.pendingSendData.set(streamId, pending);
        return;
      }

      const chunkSize = Math.min(maxSend, data.length - offset);
      const chunk = data.subarray(offset, offset + chunkSize);
      offset += chunkSize;
      const isLast = offset >= data.length && endStream;

      this.write(buildDataFrame(streamId, chunk, isLast));
      this.connectionSendWindow -= chunkSize;
      const currentStreamWin = this.streamSendWindows.get(streamId) ?? this.initialStreamSendWindow;
      this.streamSendWindows.set(streamId, currentStreamWin - chunkSize);
    }
  }

  private flushPendingSendData(streamId: number): void {
    const streamIds = streamId === 0 ? [...this.pendingSendData.keys()] : [streamId];

    for (const sid of streamIds) {
      const pending = this.pendingSendData.get(sid);
      if (!pending || pending.length === 0) continue;

      while (pending.length > 0) {
        const item = pending[0]!;
        const streamWin = this.streamSendWindows.get(sid) ?? this.initialStreamSendWindow;
        const maxSend = Math.min(this.connectionSendWindow, streamWin, this.serverMaxFrameSize);

        if (maxSend <= 0) break;

        const chunkSize = Math.min(maxSend, item.data.length);
        const chunk = item.data.subarray(0, chunkSize);
        const remaining = item.data.subarray(chunkSize);
        const isLast = remaining.length === 0 && item.endStream;

        this.write(buildDataFrame(sid, chunk, isLast));
        this.connectionSendWindow -= chunkSize;
        const currentStreamWin = this.streamSendWindows.get(sid) ?? this.initialStreamSendWindow;
        this.streamSendWindows.set(sid, currentStreamWin - chunkSize);

        if (remaining.length === 0) {
          pending.shift();
        } else {
          item.data = remaining;
        }
      }

      if (pending.length === 0) {
        this.pendingSendData.delete(sid);
      }
    }
  }
}

function requireLength(frame: H2Frame, name: string, valid: boolean): void {
  if (!valid) {
    throw new ProtocolError(`HTTP/2 ${name} frame has an invalid length of ${frame.payload.length} bytes`, ErrorCode.FRAME_SIZE_ERROR);
  }
}
