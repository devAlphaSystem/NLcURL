import type { Duplex, PassThrough } from "node:stream";
import type { NLcURLRequest } from "../../core/request.js";
import { NLcURLResponse } from "../../core/response.js";
import { AbortError, HTTPError, TimeoutError, toError } from "../../core/errors.js";
import { encodeRequest } from "./encoder.js";
import { HttpResponseParser, type ParsedResponse } from "./parser.js";
import { decompressBody } from "../../utils/encoding.js";
import type { RequestTimings } from "../../core/request.js";
import { parseLinkHeader } from "../early-hints.js";
import { createBodyStream, readableBody, responseTimeout, truncateBody } from "../body-stream.js";

/** Options for the HTTP/1.1 client. */
export interface H1ClientOptions {
  /** Default headers to include in every request. */
  defaultHeaders?: Array<[string, string]>;
  /** Called when the exchange no longer needs the connection, which can be before the caller has read the body. With `false`, the connection cannot be used again. */
  onDone?: (reusable: boolean) => void;
}

/**
 * Send an HTTP/1.1 request and buffer the entire response body.
 *
 * @param {Duplex} stream - Duplex stream (typically a TLS socket).
 * @param {NLcURLRequest} request - Request to send.
 * @param {H1ClientOptions} [options] - Client options.
 * @param {Partial<RequestTimings>} [timings] - Partial timings object to populate.
 * @returns {Promise<NLcURLResponse>} Buffered HTTP response.
 */
export async function sendH1Request(stream: Duplex, request: NLcURLRequest, options: H1ClientOptions = {}, timings: Partial<RequestTimings> = {}): Promise<NLcURLResponse> {
  const encoded = encodeRequest(request, options.defaultHeaders ?? []);
  const sendStart = Date.now();

  request.onUploadProgress?.({ bytes: 0, totalBytes: encoded.length, percent: 0 });

  const parser = new HttpResponseParser(request.method ?? "GET");
  const onDownloadProgress = request.onDownloadProgress;
  let downloadTotalBytes = 0;

  if (request.onEarlyHints) {
    const earlyHintsCallback = request.onEarlyHints;
    parser.onInformational = (statusCode, headers) => {
      if (statusCode === 103) {
        const linkHeader = headers.get("link");
        if (linkHeader) {
          earlyHintsCallback(parseLinkHeader(linkHeader));
        }
      }
    };
  }

  const onHeaders = () => {
    timings.firstByte = Date.now() - sendStart;
  };
  const parsed = await exchange(stream, encoded, parser, request, onHeaders, options.onDone);

  if (onDownloadProgress) {
    downloadTotalBytes = parsed.body.length;
    onDownloadProgress({ bytes: downloadTotalBytes, totalBytes: downloadTotalBytes, percent: 100 });
  }

  const encoding = parsed.headers.get("content-encoding");
  let body: Buffer;
  if (encoding) {
    body = await decompressBody(parsed.body, encoding);
  } else {
    body = parsed.body;
  }

  const responseHeaders: Record<string, string> = {};
  for (const [k, v] of parsed.headers) {
    responseHeaders[k] = v;
  }

  return new NLcURLResponse({
    status: parsed.statusCode,
    statusText: parsed.statusMessage,
    headers: responseHeaders,
    rawHeaders: parsed.rawHeaders.map(([k, v]) => [k, v] as [string, string]),
    rawBody: body,
    httpVersion: parsed.httpVersion,
    url: request.url,
    redirectCount: 0,
    timings: {
      dns: timings.dns ?? 0,
      connect: timings.connect ?? 0,
      tls: timings.tls ?? 0,
      firstByte: timings.firstByte ?? 0,
      total: 0,
    },
    request: {
      url: request.url,
      method: request.method ?? "GET",
      headers: request.headers ?? {},
    },
  });
}

/**
 * Send an HTTP/1.1 request with a streaming response body.
 *
 * @param {Duplex} stream - Duplex stream (typically a TLS socket).
 * @param {NLcURLRequest} request - Request to send.
 * @param {H1ClientOptions} [options] - Client options.
 * @param {Partial<RequestTimings>} [timings] - Partial timings object to populate.
 * @returns {Promise<NLcURLResponse>} HTTP response with a readable body stream.
 */
export async function sendH1StreamingRequest(stream: Duplex, request: NLcURLRequest, options: H1ClientOptions = {}, timings: Partial<RequestTimings> = {}): Promise<NLcURLResponse> {
  const encoded = encodeRequest(request, options.defaultHeaders ?? []);
  const sendStart = Date.now();

  const parser = new HttpResponseParser(request.method ?? "GET");
  const bodyStream = createBodyStream();

  parser.onBodyChunk = (chunk: Buffer) => {
    bodyStream.write(chunk);
  };

  const headersMeta = await exchangeStreaming(stream, encoded, parser, request, bodyStream, options.onDone);

  timings.firstByte = Date.now() - sendStart;

  const responseHeaders: Record<string, string> = {};
  for (const [k, v] of headersMeta.headers) {
    responseHeaders[k] = v;
  }

  const outputStream = readableBody(bodyStream, headersMeta.headers.get("content-encoding"));
  outputStream.once("close", () => {
    if (!parser.isComplete) stream.destroy();
  });

  return new NLcURLResponse({
    status: headersMeta.statusCode,
    statusText: headersMeta.statusMessage,
    headers: responseHeaders,
    rawHeaders: headersMeta.rawHeaders.map(([k, v]) => [k, v] as [string, string]),
    rawBody: Buffer.alloc(0),
    body: outputStream,
    httpVersion: headersMeta.httpVersion,
    url: request.url,
    redirectCount: 0,
    timings: {
      dns: timings.dns ?? 0,
      connect: timings.connect ?? 0,
      tls: timings.tls ?? 0,
      firstByte: timings.firstByte ?? 0,
      total: 0,
    },
    request: {
      url: request.url,
      method: request.method ?? "GET",
      headers: request.headers ?? {},
    },
  });
}

/** Return whether the server keeps the connection open after a complete response. */
function keepsConnection(parser: HttpResponseParser): boolean {
  return parser.getHeadersResult().headers.get("connection")?.toLowerCase() !== "close";
}

/** Send a request and read its whole response. `onHeaders` is called once, when the headers have arrived. */
function exchange(stream: Duplex, encoded: Buffer, parser: HttpResponseParser, request: NLcURLRequest, onHeaders: () => void, onDone?: (reusable: boolean) => void): Promise<ParsedResponse> {
  return new Promise<ParsedResponse>((resolve, reject) => {
    let settled = false;
    let written = false;
    let headersReported = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      onDone?.(false);
      reject(err);
    };

    const { ms: timeoutMs } = responseTimeout(request.timeout);
    if (timeoutMs > 0) timer = setTimeout(() => fail(new TimeoutError("Response timed out", "response")), timeoutMs);

    const onData = (chunk: Buffer) => {
      try {
        const done = parser.feed(chunk);

        if (!headersReported && parser.headersParsed) {
          headersReported = true;
          onHeaders();
        }

        if (done) {
          settled = true;
          cleanup();
          onDone?.(written && keepsConnection(parser));
          resolve(parser.getResult());
        }
      } catch (err) {
        fail(toError(err));
      }
    };

    const onEnd = () => {
      parser.connectionClosed();
      if (!parser.isComplete) {
        fail(new HTTPError("Connection closed before response complete", 0));
        return;
      }
      settled = true;
      cleanup();
      onDone?.(false);
      resolve(parser.getResult());
    };

    const onError = (err: Error) => fail(new HTTPError(err.message, 0));
    const onClose = () => onError(stream.errored ?? new Error("Connection closed before response complete"));
    const onAbort = () => fail(new AbortError());

    const cleanup = () => {
      if (timer) clearTimeout(timer);
      stream.removeListener("data", onData);
      stream.removeListener("end", onEnd);
      stream.removeListener("error", onError);
      stream.removeListener("close", onClose);
      request.signal?.removeEventListener("abort", onAbort);
    };

    stream.on("data", onData);
    stream.once("end", onEnd);
    stream.once("error", onError);
    stream.once("close", onClose);
    request.signal?.addEventListener("abort", onAbort, { once: true });
    if (stream.destroyed) {
      onClose();
      return;
    }
    stream.write(encoded, (err) => {
      if (err) {
        onError(stream.errored ?? err);
        return;
      }
      written = true;
      try {
        request.onUploadProgress?.({ bytes: encoded.length, totalBytes: encoded.length, percent: 100 });
      } catch (callbackErr) {
        fail(toError(callbackErr));
      }
    });
  });
}

/** Send a request, return the headers of its response, and write the body to a stream. */
function exchangeStreaming(stream: Duplex, encoded: Buffer, parser: HttpResponseParser, request: NLcURLRequest, bodyStream: PassThrough, onDone?: (reusable: boolean) => void): Promise<Omit<ParsedResponse, "body">> {
  return new Promise<Omit<ParsedResponse, "body">>((resolve, reject) => {
    let settled = false;
    let written = false;
    let headersResolved = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      bodyStream.destroy(err);
      stream.destroy();
      onDone?.(false);
      reject(err);
    };

    const { ms: timeoutMs, coversBody } = responseTimeout(request.timeout);
    if (timeoutMs > 0) timer = setTimeout(() => fail(new TimeoutError("Response timed out", "response")), timeoutMs);

    const onData = (chunk: Buffer) => {
      try {
        const done = parser.feed(chunk);

        if (!headersResolved && parser.headersParsed) {
          headersResolved = true;
          if (!coversBody) clearTimeout(timer);
          resolve(parser.getHeadersResult());
        }

        if (done) {
          settled = true;
          cleanup();
          bodyStream.end();
          onDone?.(written && keepsConnection(parser));
        }
      } catch (err) {
        fail(toError(err));
      }
    };

    const onEnd = () => {
      if (!headersResolved) {
        onError(new HTTPError("Connection closed before headers complete", 0));
        return;
      }
      settled = true;
      parser.connectionClosed();
      cleanup();
      if (parser.isComplete) bodyStream.end();
      else truncateBody(bodyStream, new HTTPError("Connection closed before response complete", 0));
      onDone?.(false);
    };

    const onError = (err: Error) => fail(headersResolved ? err : new HTTPError(err.message, 0));
    const onClose = () => onError(new HTTPError(stream.errored?.message ?? "Connection closed before response complete", 0));
    const onAbort = () => fail(new AbortError());

    const cleanup = () => {
      if (timer) clearTimeout(timer);
      stream.removeListener("data", onData);
      stream.removeListener("end", onEnd);
      stream.removeListener("error", onError);
      stream.removeListener("close", onClose);
      request.signal?.removeEventListener("abort", onAbort);
    };

    stream.on("data", onData);
    stream.once("end", onEnd);
    stream.once("error", onError);
    stream.once("close", onClose);
    request.signal?.addEventListener("abort", onAbort, { once: true });
    if (stream.destroyed) {
      onClose();
      return;
    }
    stream.write(encoded, (err) => {
      if (err) onError(stream.errored ?? err);
      else written = true;
    });
  });
}
