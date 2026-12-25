import { describe, it, type TestContext } from "node:test";
import { strict as assert } from "node:assert";
import { once } from "node:events";
import * as http from "node:http";
import * as http2 from "node:http2";
import type { AddressInfo } from "node:net";
import { buffer } from "node:stream/consumers";

import { FormData } from "../../src/http/form-data.js";
import { encodeRequest } from "../../src/http/h1/encoder.js";
import { NLcURLSession } from "../../src/core/session.js";
import type { NLcURLRequest, NLcURLSessionConfig, RequestBody } from "../../src/core/request.js";
import { createSelfSignedCert } from "../helpers/self-signed.js";

/** Send a POST to a local TLS server. Returns the content type and the body that the server received. */
async function send(t: TestContext, httpVersion: NLcURLRequest["httpVersion"], body: unknown, options: Partial<NLcURLRequest> = {}, configure?: (session: NLcURLSession) => void, config: NLcURLSessionConfig = {}) {
  let received: { type: string | undefined; body: Buffer; encoding: string | undefined } | undefined;
  const server = http2.createSecureServer({ ...createSelfSignedCert(), allowHTTP1: true }, async (req, res) => {
    received = { type: req.headers["content-type"], body: await buffer(req), encoding: req.headers["content-encoding"] as string | undefined };
    res.end();
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const session = new NLcURLSession({ insecure: true, dns: { httpsRR: false }, httpVersion, ...config });
  configure?.(session);
  t.after(() => {
    session.close();
    server.close();
  });
  await session.post(`https://localhost:${(server.address() as AddressInfo).port}/`, body as RequestBody, options);
  return received!;
}

const form = new FormData().append("a", "1");
const bytes = new Uint8Array([0, 65, 66, 0]).subarray(1, 3);
const binary = Buffer.from([0, 255, 13, 10, 128]);

/** Create a native form with a text field, a Blob and a file. */
function createNativeForm(): globalThis.FormData {
  const nativeForm = new globalThis.FormData();
  nativeForm.append("text", "\u00e9 1");
  nativeForm.append("blob", new Blob([binary]));
  nativeForm.append("file", new Blob([binary], { type: "image/png" }), "a.png");
  return nativeForm;
}

/** Check that a received form has the fields of createNativeForm(). The parser fails when the boundary does not match the body. */
async function assertNativeForm({ type, body }: { type: string | undefined; body: Buffer }): Promise<void> {
  const received = await new Response(body, { headers: { "content-type": type! } }).formData();
  assert.deepEqual([...received.keys()], ["text", "blob", "file"]);
  assert.equal(received.get("text"), "\u00e9 1");
  const [blob, file] = [received.get("blob") as File, received.get("file") as File];
  assert.deepEqual([Buffer.from(await blob.arrayBuffer()), Buffer.from(await file.arrayBuffer())], [binary, binary]);
  assert.deepEqual([file.name, file.type], ["a.png", "image/png"]);
}

for (const httpVersion of ["1.1", "2"] as const) {
  describe(`Integration: request bodies over HTTP/${httpVersion}`, () => {
    for (const [name, body, type, expected] of [
      ["a string", "text", "text/plain; charset=utf-8", "text"],
      ["an object", { a: 1 }, "application/json", '{"a":1}'],
      ["an array", [1, 2], "application/json", "[1,2]"],
      ["an object with toJSON", { toJSON: () => ({ b: 2 }) }, "application/json", '{"b":2}'],
      ["URLSearchParams", new URLSearchParams("a=1"), "application/x-www-form-urlencoded", "a=1"],
      ["FormData", form, form.contentType, form.encode().toString()],
      ["a Buffer", Buffer.from("AB"), undefined, "AB"],
      ["a Uint8Array", bytes, undefined, "AB"],
      ["an ArrayBuffer", bytes.slice().buffer, undefined, "AB"],
      ["a DataView", new DataView(bytes.buffer, 1, 2), undefined, "AB"],
      ["a Blob", new Blob(["AB"], { type: "text/csv" }), "text/csv", "AB"],
      ["a Blob without a type", new Blob(["AB"]), undefined, "AB"],
    ] as const) {
      it(`sends ${name}`, { timeout: 2000 }, async (t) => {
        const received = await send(t, httpVersion, body);
        assert.deepEqual([received.type, received.body.toString()], [type, expected]);
      });
    }

    it("keeps a content type from the caller in any letter case", { timeout: 2000 }, async (t) => {
      const received = await send(t, httpVersion, { a: 1 }, { headers: { "CONTENT-type": "application/vnd.api+json" } });
      assert.equal(received.type, "application/vnd.api+json");
    });

    it("sends a native FormData", { timeout: 2000 }, async (t) => {
      await assertNativeForm(await send(t, httpVersion, createNativeForm()));
    });

    it("sends a native FormData that an interceptor sets, with compressBody", { timeout: 2000 }, async (t) => {
      const setBody = (session: NLcURLSession) => session.onRequest((req) => ({ ...req, body: createNativeForm() }));
      await assertNativeForm(await send(t, httpVersion, "text", { compressBody: "gzip" }, setBody));
    });

    it("keeps a content type from the caller for a Blob", { timeout: 2000 }, async (t) => {
      const setHeader = (session: NLcURLSession) => session.onRequest((req) => ({ ...req, headers: { "Content-TYPE": "text/plain" } }));
      const received = await send(t, httpVersion, new Blob(["a"], { type: "text/csv" }), {}, setHeader);
      assert.equal(received.type, "text/plain");
    });

    it("refuses an unsupported body that an interceptor sets", { timeout: 2000 }, async (t) => {
      const sent = send(t, httpVersion, "text", {}, (session) => session.onRequest((req) => ({ ...req, body: new Map() as unknown as RequestBody })));
      await assert.rejects(sent, { code: "ERR_VALIDATION", message: "Request body of type Map is not supported. Use Object.fromEntries(map) instead." });
    });
  });
}

describe("Integration: request body types that are refused", () => {
  for (const [body, message] of [
    [{ [Symbol.toStringTag]: "FormData" }, "Request body is a FormData object that Node.js cannot read. Use the FormData class of Node.js instead."],
    [{ [Symbol.toStringTag]: "Blob" }, "Request body is a Blob object that Node.js cannot read. Use the Blob class of Node.js instead."],
    [new Map([["a", 1]]), "Request body of type Map is not supported. Use Object.fromEntries(map) instead."],
    [new Set([1]), "Request body of type Set is not supported. Use Array.from(set) instead."],
    [42, "Request body of type number is not supported. Use a string instead."],
  ] as const) {
    it(message, { timeout: 2000 }, async (t) => {
      const session = new NLcURLSession({ dns: { httpsRR: false } });
      t.after(() => session.close());
      await assert.rejects(session.post("http://127.0.0.1:1/", body as unknown as RequestBody), { code: "ERR_VALIDATION", message });
    });
  }
});

describe("Integration: a native FormData that is sent again", () => {
  for (const [name, config, statuses] of [
    ["a 307 redirect", {}, [307, 200]],
    ["a 308 redirect", {}, [308, 200]],
    ["a retry", { retry: { count: 1, delay: 1, jitter: 0 } }, [503, 200]],
    ["a digest challenge", { auth: { type: "digest", username: "u", password: "p" } }, [401, 200]],
  ] as Array<[string, NLcURLSessionConfig, number[]]>) {
    it(`keeps the boundary of the body after ${name}`, { timeout: 2000 }, async (t) => {
      const received = await sendAgain(t, config, statuses);
      assert.equal(received.length, 2);
      for (const request of received) await assertNativeForm(request);
      assert.deepEqual(received[1], received[0]);
    });
  }

  it("drops the body and its content type when a redirect turns into GET", { timeout: 2000 }, async (t) => {
    const received = await sendAgain(t, {}, [303, 200]);
    assert.deepEqual(received[1], { type: undefined, body: Buffer.alloc(0) });
  });
});

/** Send a native form to a local server that answers with one status after the other. */
async function sendAgain(t: TestContext, config: NLcURLSessionConfig, statuses: number[]) {
  const received: Array<{ type: string | undefined; body: Buffer }> = [];
  const server = http.createServer(async (req, res) => {
    const status = statuses[received.length]!;
    received.push({ type: req.headers["content-type"], body: await buffer(req) });
    if (status < 400) res.setHeader("location", "/");
    if (status === 401) res.setHeader("www-authenticate", 'Digest realm="r", nonce="n", qop="auth"');
    res.writeHead(status).end();
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const session = new NLcURLSession(config);
  t.after(() => {
    session.close();
    server.close();
  });
  const response = await session.post(`http://127.0.0.1:${(server.address() as AddressInfo).port}/`, createNativeForm());
  assert.equal(response.status, 200);
  return received;
}

describe("Integration: encoding a body that was not read", () => {
  for (const body of [new globalThis.FormData(), new Blob(["a"])]) {
    it(`refuses a ${Object.prototype.toString.call(body)}`, () => {
      assert.throws(() => encodeRequest({ url: "http://localhost/", method: "POST", body }, []), { message: /body must be pre-drained before encoding/ });
    });
  }
});
