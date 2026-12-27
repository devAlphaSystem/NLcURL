import { PassThrough, type Duplex, type Readable, type Transform } from "node:stream";
import type { Gunzip } from "node:zlib";
import type { NLcURLRequest } from "../core/request.js";
import { createDecompressStreams } from "../utils/encoding.js";

const ignoreError = () => {};

/** Pass the error of a failed stream to a listener that is added after the failure. */
function replayError(stream: Readable): void {
  stream.once("close", () => {
    const err = stream.errored;
    if (!err) return;
    stream.on("newListener", (event, listener) => {
      if (event === "error") process.nextTick(listener, err);
    });
  });
}

/**
 * Return the time limit for a response.
 *
 * @param {NLcURLRequest["timeout"]} timeout - Timeout of the request.
 * @returns {{ ms: number; coversBody: boolean }} Limit in milliseconds (0 for none), and whether it also limits a streamed body. `timeout.response` alone ends with the headers.
 */
export function responseTimeout(timeout: NLcURLRequest["timeout"]): { ms: number; coversBody: boolean } {
  if (typeof timeout === "number") return { ms: timeout, coversBody: true };
  if (timeout?.total !== undefined) return { ms: timeout.total, coversBody: true };
  return { ms: timeout?.response ?? 0, coversBody: false };
}

/**
 * Take the time that a request has waited off its limit.
 *
 * @param {NLcURLRequest["timeout"]} timeout - Timeout of the request.
 * @param {number} waitedMs - Time in milliseconds that has passed.
 * @returns {NLcURLRequest["timeout"]} Timeout for the rest of the request. Limits for a single phase stay the same.
 */
export function shortenTimeout(timeout: NLcURLRequest["timeout"], waitedMs: number): NLcURLRequest["timeout"] {
  if (typeof timeout === "number") return Math.max(1, timeout - waitedMs);
  if (timeout?.total !== undefined) return { ...timeout, total: Math.max(1, timeout.total - waitedMs) };
  return timeout;
}

/** Streams that fail only after their last byte. */
const truncated = new WeakSet<Duplex>();

/** Let the caller read the bytes that are left, and then fail the stream instead of ending it. */
function failAtEnd(stream: Duplex, err: Error): void {
  truncated.add(stream);
  const read = stream.read.bind(stream);
  stream.read = (size?: number) => {
    const chunk = read(size);
    if (stream.readableLength === 0 && stream.writableLength === 0) stream.destroy(err);
    return chunk;
  };
}

/**
 * Fail a body whose connection ended too early. The bytes that arrived come before the error.
 * As with a complete body, nothing happens until the caller reads.
 *
 * @param {PassThrough} body - Stream from {@link createBodyStream}.
 * @param {Error} err - Error for the caller.
 */
export function truncateBody(body: PassThrough, err: Error): void {
  failAtEnd(body, err);
  body.end();
}

/**
 * Create the stream that receives the body bytes of a streamed response.
 *
 * When the body cannot be completed, destroy this stream with the error. The caller may never
 * listen to the body, and an unhandled "error" event would end the process.
 *
 * @returns {PassThrough} Body stream for the connection to write to.
 */
export function createBodyStream(): PassThrough {
  const body = new PassThrough();
  body.on("error", ignoreError);
  replayError(body);
  return body;
}

/**
 * Return the stream that the caller reads: the body itself, or its decompressed form.
 * It fails with the same error as the body. A listener that is added after the failure still gets the error.
 * A body without any byte is empty in every encoding (HEAD, 204, 304 or a length of zero).
 *
 * @param {PassThrough} body - Stream from {@link createBodyStream}. It may have failed already.
 * @param {string | undefined} contentEncoding - Comma-separated encoding list.
 * @returns {Readable} Stream for the caller.
 */
export function readableBody(body: PassThrough, contentEncoding: string | undefined): Readable {
  let source: Duplex = body;
  for (const decompressor of createDecompressStreams(contentEncoding)) source = decompress(source, decompressor, body);
  return source;
}

/** Pipe a stream into a decompressor, which then fails with the same error as its source. As with the body, its error may have no listener. */
function decompress(source: Duplex, decompressor: Transform, body: PassThrough): Duplex {
  decompressor.on("error", ignoreError);
  replayError(decompressor);
  source.once("error", (err) => {
    if (!truncated.has(source)) {
      decompressor.destroy(err);
      return;
    }
    (decompressor as Gunzip).flush(() => {
      failAtEnd(decompressor, err);
      decompressor.push(null);
    });
  });
  source.once("end", () => {
    if (!body.readableDidRead) decompressor._flush = (callback) => callback();
    decompressor.end();
  });
  return source.pipe(decompressor, { end: false });
}
