/** Parsed HTTP/1.x response. */
export interface ParsedResponse {
  /** HTTP version string (e.g. "1.1"). */
  httpVersion: string;
  /** Response status code. */
  statusCode: number;
  /** Response status message. */
  statusMessage: string;
  /** Case-insensitive header map (last value wins). */
  headers: Map<string, string>;
  /** Raw header pairs preserving original casing and order. */
  rawHeaders: Array<[string, string]>;
  /** Response body buffer. */
  body: Buffer;
}

enum ParserState {
  StatusLine,
  Headers,
  Body,
  ChunkedBody,
  Trailers,
  Complete,
}

const STATUS_LINE_RE = /^(HTTP\/\d\.\d)\s+(\d{3})\s*(.*)$/;

/** Incremental HTTP/1.x response parser. */
export class HttpResponseParser {
  private requestMethod: string;
  private state = ParserState.StatusLine;
  private bufferChunks: Buffer[] = [];
  private bufferLength = 0;
  private headerBytes = 0;
  private httpVersion = "";
  private statusCode = 0;
  private statusMessage = "";
  private headers = new Map<string, string>();
  private rawHeaders: Array<[string, string]> = [];
  private contentLength = -1;
  private isChunked = false;
  private bodyChunks: Buffer[] = [];
  private bodyBytesRead = 0;
  /** Bytes of data that the current chunk still has. */
  private chunkDataLeft = 0;
  /** Whether the line end after the data of a chunk is expected. */
  private inChunkEnd = false;
  private result: ParsedResponse | null = null;

  /** Callback for body chunks during incremental parsing. */
  public onBodyChunk?: (chunk: Buffer) => void;

  /** B12: Callback for 1xx informational responses (103 Early Hints). */
  public onInformational?: (statusCode: number, headers: Map<string, string>, rawHeaders: Array<[string, string]>) => void;

  private static readonly MAX_HEADER_SIZE = 262144;
  private static readonly MAX_BODY_SIZE = 134217728;
  private static readonly MAX_HEADER_COUNT = 500;

  /**
   * Create a new HTTP response parser.
   *
   * @param {string} [requestMethod] - HTTP method of the originating request.
   */
  constructor(requestMethod = "GET") {
    this.requestMethod = requestMethod.toUpperCase();
  }

  /**
   * Feed data into the parser.
   *
   * @param {Buffer} data - Incoming data chunk.
   * @returns {boolean} `true` when the response is fully parsed.
   */
  private get buffer(): Buffer {
    if (this.bufferChunks.length === 0) return Buffer.alloc(0);
    if (this.bufferChunks.length === 1) return this.bufferChunks[0]!;
    const merged = Buffer.concat(this.bufferChunks, this.bufferLength);
    this.bufferChunks = [merged];
    return merged;
  }

  private set buffer(buf: Buffer) {
    if (buf.length === 0) {
      this.bufferChunks = [];
      this.bufferLength = 0;
    } else {
      this.bufferChunks = [buf];
      this.bufferLength = buf.length;
    }
  }

  feed(data: Buffer): boolean {
    this.bufferChunks.push(data);
    this.bufferLength += data.length;

    while (this.state !== ParserState.Complete) {
      switch (this.state) {
        case ParserState.StatusLine:
          if (!this.parseStatusLine()) return false;
          break;
        case ParserState.Headers:
          if (!this.parseHeaders()) return false;
          break;
        case ParserState.Body:
          if (!this.parseBody()) return false;
          break;
        case ParserState.ChunkedBody:
          if (!this.parseChunkedBody()) return false;
          break;
        case ParserState.Trailers:
          if (!this.parseTrailers()) return false;
          break;
      }
    }

    return true;
  }

  /**
   * Return the fully parsed response.
   *
   * @returns {ParsedResponse} Parsed response including body.
   */
  getResult(): ParsedResponse {
    if (!this.result) {
      throw new Error("Response not fully parsed");
    }
    return this.result;
  }

  /** Whether response headers have been fully parsed. */
  get headersParsed(): boolean {
    return this.state === ParserState.Body || this.state === ParserState.ChunkedBody || this.state === ParserState.Trailers || this.state === ParserState.Complete;
  }

  /** Whether the whole response has been parsed. */
  get isComplete(): boolean {
    return this.state === ParserState.Complete;
  }

  /**
   * Return parsed headers without body data.
   *
   * @returns {Omit<ParsedResponse, "body">} Response metadata excluding the body.
   */
  getHeadersResult(): Omit<ParsedResponse, "body"> {
    if (!this.headersParsed) {
      throw new Error("Headers not fully parsed");
    }
    return {
      httpVersion: this.httpVersion,
      statusCode: this.statusCode,
      statusMessage: this.statusMessage,
      headers: this.headers,
      rawHeaders: this.rawHeaders,
    };
  }

  /**
   * Return unconsumed data remaining in the parser buffer.
   *
   * @returns {Buffer} Leftover bytes after the parsed response.
   */
  getRemainder(): Buffer {
    return this.buffer;
  }

  /** Read one line of the status line, headers or trailers, which share one size limit. Returns `null` when the line is incomplete. */
  private readHeaderLine(limitError: string): string | null {
    const idx = this.buffer.indexOf("\r\n");
    const lineBytes = idx === -1 ? this.buffer.length : idx + 2;
    if (this.headerBytes + lineBytes > HttpResponseParser.MAX_HEADER_SIZE) {
      throw new Error(limitError);
    }
    if (idx === -1) return null;

    this.headerBytes += lineBytes;
    const line = this.buffer.subarray(0, idx).toString("latin1");
    this.buffer = this.buffer.subarray(lineBytes);
    return line;
  }

  private parseStatusLine(): boolean {
    this.headerBytes = 0;
    const line = this.readHeaderLine("Status line too long");
    if (line === null) return false;

    const match = STATUS_LINE_RE.exec(line);
    if (!match) {
      throw new Error(`Invalid HTTP status line: ${line.substring(0, 100)}`);
    }

    this.httpVersion = match[1]!;
    this.statusCode = parseInt(match[2]!, 10);
    this.statusMessage = match[3] ?? "";
    this.state = ParserState.Headers;
    return true;
  }

  private parseHeaders(): boolean {
    while (true) {
      const line = this.readHeaderLine("Header section too large");
      if (line === null) return false;

      if (line === "") {
        this.finalizeHeaders();
        return true;
      }

      if ((line.startsWith(" ") || line.startsWith("\t")) && this.rawHeaders.length > 0) {
        const lastPair = this.rawHeaders[this.rawHeaders.length - 1]!;
        const continuation = " " + line.trim();
        lastPair[1] += continuation;
        const lower = lastPair[0].toLowerCase();
        this.headers.set(lower, this.headers.get(lower)! + continuation);
        continue;
      }

      const colonIdx = line.indexOf(":");
      if (colonIdx === -1) {
        throw new Error(`Invalid header line: ${line.substring(0, 100)}`);
      }

      const name = line.substring(0, colonIdx);
      if (!name) {
        throw new Error("Empty header name");
      }
      const value = line.substring(colonIdx + 1).trim();
      this.rawHeaders.push([name, value]);

      if (this.rawHeaders.length > HttpResponseParser.MAX_HEADER_COUNT) {
        throw new Error("Too many response headers");
      }

      const lower = name.toLowerCase();
      const existing = this.headers.get(lower);
      if (existing !== undefined) {
        const sep = lower === "set-cookie" ? "; " : ", ";
        this.headers.set(lower, existing + sep + value);
      } else {
        this.headers.set(lower, value);
      }
    }
  }

  private finalizeHeaders(): void {
    if (this.statusCode >= 100 && this.statusCode < 200) {
      if (this.onInformational) {
        this.onInformational(this.statusCode, this.headers, this.rawHeaders);
      }
      this.state = ParserState.StatusLine;
      this.headers = new Map<string, string>();
      this.rawHeaders = [];
      this.statusCode = 0;
      this.statusMessage = "";
      this.httpVersion = "";
      return;
    }

    if (this.requestMethod === "HEAD" || this.statusCode === 204 || this.statusCode === 304) {
      this.finalize();
      return;
    }

    const te = this.headers.get("transfer-encoding");
    const cl = this.headers.get("content-length");

    if (te && cl !== undefined) {
      this.headers.delete("content-length");
    }

    if (te) {
      const encodings = te
        .toLowerCase()
        .split(",")
        .map((e) => e.trim());
      for (const enc of encodings) {
        if (enc !== "chunked" && enc !== "identity") {
          throw new Error(`Unsupported Transfer-Encoding: ${enc}`);
        }
      }
    }

    if (te && te.toLowerCase().includes("chunked")) {
      this.isChunked = true;
      this.state = ParserState.ChunkedBody;
      return;
    }

    const clVal = this.headers.get("content-length");
    if (clVal !== undefined) {
      this.contentLength = parseInt(clVal, 10);
      if (Number.isNaN(this.contentLength) || this.contentLength < 0) {
        throw new Error(`Invalid content-length: ${clVal}`);
      }
      if (this.contentLength === 0) {
        this.finalize();
        return;
      }
      if (!this.onBodyChunk && this.contentLength > HttpResponseParser.MAX_BODY_SIZE) {
        throw new Error("Response body exceeds maximum size");
      }
      this.state = ParserState.Body;
      return;
    }

    this.contentLength = -1;
    this.state = ParserState.Body;
  }

  private parseBody(): boolean {
    if (this.contentLength >= 0) {
      const needed = this.contentLength - this.bodyBytesRead;
      if (this.buffer.length >= needed) {
        const chunk = this.buffer.subarray(0, needed);
        this.emitOrAccumulate(chunk);
        this.bodyBytesRead += needed;
        this.buffer = this.buffer.subarray(needed);
        this.finalize();
        return true;
      }
      if (this.buffer.length > 0) {
        const chunk = this.buffer.subarray();
        this.emitOrAccumulate(chunk);
        this.bodyBytesRead += chunk.length;
      }
      this.buffer = Buffer.alloc(0);
      return false;
    }

    if (this.buffer.length > 0) {
      const chunk = this.buffer.subarray();
      this.emitOrAccumulate(chunk);
      this.bodyBytesRead += chunk.length;
      if (!this.onBodyChunk && this.bodyBytesRead > HttpResponseParser.MAX_BODY_SIZE) {
        throw new Error("Response body exceeds maximum size");
      }
      this.buffer = Buffer.alloc(0);
    }
    return false;
  }

  /** Pass on the data of each chunk as it arrives, so that a large chunk does not have to be complete first. */
  private parseChunkedBody(): boolean {
    while (true) {
      if (this.chunkDataLeft > 0) {
        const data = Buffer.from(this.buffer.subarray(0, this.chunkDataLeft));
        if (data.length === 0) return false;
        this.emitOrAccumulate(data);
        this.bodyBytesRead += data.length;
        this.chunkDataLeft -= data.length;
        this.buffer = this.buffer.subarray(data.length);
        if (this.chunkDataLeft > 0) return false;
        this.inChunkEnd = true;
      }

      if (this.inChunkEnd) {
        if (this.buffer.length < 2) return false;
        this.buffer = this.buffer.subarray(2);
        this.inChunkEnd = false;
      }

      const idx = this.buffer.indexOf("\r\n");
      if (idx === -1) return false;

      const sizeLine = this.buffer.subarray(0, idx).toString("latin1").trim();
      const semiIdx = sizeLine.indexOf(";");
      const sizeStr = semiIdx >= 0 ? sizeLine.substring(0, semiIdx) : sizeLine;
      const chunkSize = parseInt(sizeStr, 16);

      if (!Number.isSafeInteger(chunkSize) || chunkSize < 0) {
        throw new Error(`Invalid chunk size: ${sizeLine.substring(0, 20)}`);
      }
      if (!this.onBodyChunk && this.bodyBytesRead + chunkSize > HttpResponseParser.MAX_BODY_SIZE) {
        throw new Error("Response body exceeds maximum size");
      }

      this.buffer = this.buffer.subarray(idx + 2);
      if (chunkSize === 0) {
        this.state = ParserState.Trailers;
        return true;
      }
      this.chunkDataLeft = chunkSize;
    }
  }

  private parseTrailers(): boolean {
    while (true) {
      const line = this.readHeaderLine("Header section too large");
      if (line === null) return false;

      if (line === "") {
        this.finalize();
        return true;
      }

      const colonIdx = line.indexOf(":");
      if (colonIdx > 0) {
        const name = line.substring(0, colonIdx);
        const value = line.substring(colonIdx + 1).trim();
        this.rawHeaders.push([name, value]);
        const lower = name.toLowerCase();
        if (lower !== "transfer-encoding" && lower !== "content-length" && lower !== "host" && lower !== "trailer") {
          const existing = this.headers.get(lower);
          if (existing !== undefined) {
            this.headers.set(lower, existing + ", " + value);
          } else {
            this.headers.set(lower, value);
          }
        }
      }
    }
  }

  private emitOrAccumulate(chunk: Buffer): void {
    if (this.onBodyChunk) {
      this.onBodyChunk(chunk);
    } else {
      this.bodyChunks.push(chunk);
    }
  }

  private finalize(): void {
    this.state = ParserState.Complete;
    this.result = {
      httpVersion: this.httpVersion,
      statusCode: this.statusCode,
      statusMessage: this.statusMessage,
      headers: this.headers,
      rawHeaders: this.rawHeaders,
      body: Buffer.concat(this.bodyChunks),
    };
  }

  /** Signal that the connection has closed, finalizing any in-progress response. */
  connectionClosed(): void {
    if (this.state === ParserState.Body && this.contentLength === -1) {
      this.finalize();
    }
  }
}
