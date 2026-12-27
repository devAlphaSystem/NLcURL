import { describe, it } from "node:test";
import { strict as assert } from "node:assert";
import { once } from "node:events";
import { PassThrough } from "node:stream";
import { SSEClient, type SSEClientOptions, type SSEFetchResult } from "../../src/sse/client.js";

async function firstEventData(chunks: Buffer[]): Promise<string> {
  const client = new SSEClient("http://localhost/", {
    retryMs: 60000,
    fetch: async () => ({
      status: 200,
      headers: {},
      body: (async function* () {
        yield* chunks;
      })(),
    }),
  });
  try {
    const [event] = await once(client, "event", { signal: AbortSignal.timeout(1000) });
    return event.data;
  } finally {
    client.close();
  }
}

describe("SSEClient", () => {
  it("decodes text split at every byte position", async () => {
    const bytes = Buffer.from("\ufeffdata: h\u00e9llo \u20ac\u{1f600}\n\n");
    for (let i = 0; i <= bytes.length; i++) {
      assert.equal(await firstEventData([bytes.subarray(0, i), bytes.subarray(i)]), "h\u00e9llo \u20ac\u{1f600}", `split at byte ${i}`);
    }
  });

  it("emits the last event when the stream ends inside a character", async () => {
    assert.equal(await firstEventData([Buffer.from("data: a\u20ac").subarray(0, -1)]), "a\ufffd");
  });
});

describe("SSEClient without an error listener", () => {
  async function* lostStream(data: string) {
    yield `data: ${data}\n\n`;
    throw new Error("connection lost");
  }
  const respond = (status: number, body: SSEFetchResult["body"]): SSEFetchResult => ({ status, headers: {}, body });

  it("reconnects after a lost stream", { timeout: 2000 }, async () => {
    let visits = 0;
    const client = new SSEClient("http://localhost/", { retryMs: 1, fetch: async () => respond(200, lostStream(String(++visits))) });
    const received: string[] = [];
    await new Promise<void>((resolve) => {
      client.on("event", (event) => {
        received.push(event.data);
        if (received.length === 3) resolve();
      });
    });
    client.close();
    assert.deepEqual(received, ["1", "2", "3"]);
  });

  const cases: Array<[string, SSEClientOptions["fetch"]]> = [
    ["a failed connection", () => Promise.reject(new Error("connect ECONNREFUSED"))],
    ["an HTTP error status", async () => respond(404, lostStream(""))],
    ["an exception from an event listener", async () => respond(200, lostStream("1"))],
  ];
  for (const [name, fetch] of cases) {
    it(`still emits ${name}`, { timeout: 2000 }, async (t) => {
      const client = new SSEClient("http://localhost/", { retryMs: 60000, fetch });
      const { mock } = t.mock.method(client, "emit", (event: string) => {
        if (event === "event") throw new Error("from the listener");
        return true;
      });
      await new Promise((resolve) => setImmediate(resolve));
      client.close();
      assert.ok(mock.calls.some((call) => call.arguments[0] === "error"));
    });
  }
});

describe("SSEClient that is closed while it connects", () => {
  for (const status of [200, 500]) {
    it(`stays closed and releases a late response with status ${status}`, { timeout: 2000 }, async (t) => {
      const response = Promise.withResolvers<SSEFetchResult>();
      const body = new PassThrough();
      let visits = 0;
      const client = new SSEClient("http://localhost/", { retryMs: 1, fetch: () => (visits++, response.promise) });
      t.after(() => client.close());
      const events: string[] = [];
      for (const name of ["open", "close", "error", "event"] as const) client.on(name, () => events.push(name));
      assert.equal(client.state, "connecting");
      client.close();
      body.write("data: late\n\n");
      response.resolve({ status, headers: {}, body });
      await new Promise((resolve) => setImmediate(resolve));
      assert.deepEqual([events, client.state, body.destroyed, visits], [["close"], "closed", true, 1]);
    });
  }
});

describe("SSEClient with an error listener", () => {
  it("reports a lost stream and reconnects", { timeout: 2000 }, async () => {
    let visits = 0;
    const lost = async function* () {
      throw new Error("connection lost");
    };
    const client = new SSEClient("http://localhost/", { retryMs: 1, fetch: async () => (visits++, { status: 200, headers: {}, body: lost() }) });
    const messages: string[] = [];
    await new Promise<void>((resolve) => {
      client.on("error", (err) => {
        if (messages.push(err.message) === 2) resolve();
      });
    });
    client.close();
    assert.deepEqual([messages, visits], [["connection lost", "connection lost"], 2]);
  });
});
