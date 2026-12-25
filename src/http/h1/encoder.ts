import { types } from "node:util";
import type { NLcURLRequest, RequestBody } from "../../core/request.js";
import { FormData } from "../form-data.js";
import { NLcURLError } from "../../core/errors.js";
import { validateBody, validateHeaderName, validateHeaderValue } from "../../core/validation.js";

/**
 * Encode an HTTP/1.1 request into a wire-format buffer.
 *
 * @param {NLcURLRequest} request - Request to encode.
 * @param {Array<[string, string]>} defaultHeaders - Default headers to merge.
 * @returns {Buffer} Wire-format request buffer.
 */
export function encodeRequest(request: NLcURLRequest, defaultHeaders: Array<[string, string]>): Buffer {
  const url = new URL(request.url);
  const path = url.pathname + url.search;
  const host = url.port ? `${url.hostname}:${url.port}` : url.hostname;

  const lines: string[] = [];
  lines.push(`${request.method} ${path} HTTP/1.1`);

  const headerMap = new Map<string, string>();

  for (const [k, v] of defaultHeaders) {
    headerMap.set(k.toLowerCase(), v);
  }

  if (!headerMap.has("host")) {
    headerMap.set("host", host);
  }

  if (request.headers) {
    for (const [k, v] of Object.entries(request.headers)) {
      headerMap.set(k.toLowerCase(), v);
    }
  }

  let bodyBuffer: Buffer | undefined;
  let isStreamBody = false;
  if (request.body !== undefined && request.body !== null) {
    if (request.body instanceof ReadableStream) {
      isStreamBody = true;
      if (!headerMap.has("transfer-encoding")) {
        headerMap.set("transfer-encoding", "chunked");
      }
    } else {
      bodyBuffer = serializeBody(request.body);
      if (headerMap.has("content-length")) {
        const declaredLength = parseInt(headerMap.get("content-length")!, 10);
        if (!Number.isNaN(declaredLength) && declaredLength !== bodyBuffer.length) {
          throw new Error(`Content-Length mismatch: header declares ${declaredLength} bytes but body is ${bodyBuffer.length} bytes`);
        }
      } else {
        headerMap.set("content-length", String(bodyBuffer.length));
      }
    }
    const contentType = defaultContentType(request.body);
    if (contentType && !headerMap.has("content-type")) {
      headerMap.set("content-type", contentType);
    }
  }

  if (headerMap.has("transfer-encoding")) {
    const te = headerMap.get("transfer-encoding")!.toLowerCase();
    if (te.includes("chunked")) {
      headerMap.delete("content-length");
    }
  }

  for (const [k, v] of headerMap) {
    validateHeaderName(k);
    validateHeaderValue(k, v);
    lines.push(`${k}: ${v}`);
  }

  lines.push("");
  lines.push("");

  const head = Buffer.from(lines.join("\r\n"), "latin1");
  if (bodyBuffer) {
    return Buffer.concat([head, bodyBuffer]);
  }
  return head;
}

/** Whether the body is raw bytes: a Buffer, another view of an ArrayBuffer, or the ArrayBuffer itself. */
export function isBinaryBody(body: unknown): body is ArrayBuffer | ArrayBufferView {
  return ArrayBuffer.isView(body) || types.isAnyArrayBuffer(body);
}

/** The type tag also recognizes objects from another realm. On Node.js 18, reading the global FormData class prints a warning. */
function typeTag(body: unknown): string {
  return Object.prototype.toString.call(body).slice(8, -1);
}

function isNativeForm(body: unknown): body is globalThis.FormData {
  return typeTag(body) === "FormData";
}

function isBlob(body: unknown): body is Blob {
  return ["Blob", "File"].includes(typeTag(body));
}

/**
 * Return the content type of a body for a request that does not set one.
 *
 * @param {RequestBody} body - Request body.
 * @returns {string | undefined} Content type, or `undefined` for raw bytes and for no body.
 */
export function defaultContentType(body: RequestBody): string | undefined {
  if (typeof body === "string") return "text/plain; charset=utf-8";
  if (body instanceof URLSearchParams) return "application/x-www-form-urlencoded";
  if (body instanceof FormData) return body.contentType;
  if (!body || isBinaryBody(body) || body instanceof ReadableStream) return undefined;
  return "application/json";
}

/**
 * Encode a request body into the bytes to send. HTTP/1.1 and HTTP/2 share it.
 *
 * @param {RequestBody} body - Request body.
 * @returns {Buffer} Encoded body.
 * @throws {NLcURLError} If the body type is not supported.
 */
export function serializeBody(body: RequestBody): Buffer {
  if (body === null || body === undefined) return Buffer.alloc(0);
  if (Buffer.isBuffer(body)) return body;
  if (ArrayBuffer.isView(body)) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  if (types.isAnyArrayBuffer(body)) return Buffer.from(body);
  if (typeof body === "string") return Buffer.from(body, "utf-8");
  if (body instanceof URLSearchParams) {
    return Buffer.from(body.toString(), "utf-8");
  }
  if (body instanceof FormData) {
    return body.encode();
  }
  if (body instanceof ReadableStream || isNativeForm(body) || isBlob(body)) {
    throw new Error(`${typeTag(body)} body must be pre-drained before encoding. Use drainRequestBody() first.`);
  }
  validateBody(body);
  return Buffer.from(JSON.stringify(body), "utf-8");
}

/**
 * Drain a ReadableStream into a single buffer.
 *
 * @param {ReadableStream<Uint8Array>} stream - Web ReadableStream.
 * @returns {Promise<Buffer>} Concatenated buffer of all chunks.
 */
async function drainReadableStream(stream: ReadableStream<Uint8Array>): Promise<Buffer> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks);
}

/**
 * Read a native form or a Blob.
 *
 * @param {globalThis.FormData | Blob} body - Request body.
 * @returns {Promise<{ bytes: ArrayBuffer; contentType: string }>} Encoded body and its content type. The type of a Blob can be empty.
 * @throws {NLcURLError} If the body is not an object that Node.js can read.
 */
async function readNativeBody(body: globalThis.FormData | Blob): Promise<{ bytes: ArrayBuffer; contentType: string }> {
  if (isNativeForm(body)) {
    const response = new Response(body);
    const contentType = response.headers.get("content-type");
    if (contentType?.startsWith("multipart/form-data")) return { bytes: await response.arrayBuffer(), contentType };
  } else if (typeof body.arrayBuffer === "function") {
    return { bytes: await body.arrayBuffer(), contentType: body.type };
  }
  throw new NLcURLError(`Request body is a ${typeTag(body)} object that Node.js cannot read. Use the ${typeTag(body)} class of Node.js instead.`, "ERR_VALIDATION");
}

/**
 * Drain a stream, a native form or a Blob into a buffered request.
 *
 * @param {NLcURLRequest} request - Request with a body of any type.
 * @returns {Promise<NLcURLRequest>} Request with the body fully buffered, and with the content type of a form or a Blob.
 */
export async function drainRequestBody(request: NLcURLRequest): Promise<NLcURLRequest> {
  if (request.body instanceof ReadableStream) {
    const buffered = await drainReadableStream(request.body);
    return { ...request, body: buffered };
  }
  if (isNativeForm(request.body) || isBlob(request.body)) {
    const { bytes, contentType } = await readNativeBody(request.body);
    const headers = { ...request.headers };
    if (contentType && !Object.keys(headers).some((name) => name.toLowerCase() === "content-type")) {
      headers["content-type"] = contentType;
    }
    return { ...request, body: Buffer.from(bytes), headers };
  }
  return request;
}
