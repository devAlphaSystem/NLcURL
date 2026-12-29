import { describe, it, type TestContext } from "node:test";
import { strict as assert } from "node:assert";
import { execFile } from "node:child_process";
import { once } from "node:events";
import { PassThrough } from "node:stream";
import { promisify } from "node:util";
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

describe("SSEClient that stops", () => {
  /** Start a client whose server always gives this answer, and record its events in order. */
  function start(t: TestContext, status: number, data: string, options: Partial<SSEClientOptions> = {}) {
    const events: string[] = [];
    const stats = { visits: 0 };
    const answer = async function* () {
      yield data;
    };
    const client = new SSEClient("http://localhost/", {
      retryMs: 1,
      fetch: async () => {
        stats.visits++;
        return { status, headers: {}, body: answer() };
      },
      ...options,
    });
    t.after(() => client.close());
    client.on("event", (event) => events.push(event.data));
    client.on("error", () => events.push("error"));
    client.on("close", () => events.push("close"));
    return { client, events, stats };
  }
  const wait = () => new Promise((resolve) => setTimeout(resolve, 30));

  for (const status of [204, 404]) {
    it(`does not reconnect after status ${status}`, { timeout: 2000 }, async (t) => {
      const { client, events, stats } = start(t, status, "");
      await wait();
      assert.deepEqual([events, client.state, stats.visits], [["error", "close"], "closed", 1]);
    });
  }

  for (const [name, data] of [
    ["in the same chunk", "data: 1\n\ndata: 2\n\n"],
    ["at the end of the stream", "data: 1\n\ndata: 2"],
  ] as const) {
    it(`delivers no event after close() in a listener, with more data ${name}`, { timeout: 2000 }, async (t) => {
      const { client, events, stats } = start(t, 200, data);
      client.on("event", () => client.close());
      await wait();
      assert.deepEqual([events, client.state, stats.visits], [["1", "close"], "closed", 1]);
    });
  }

  const ways: Array<[string, number, Partial<SSEClientOptions>, (client: SSEClient) => void, string[]]> = [
    ["close()", 200, { retryMs: 60000 }, (client) => client.close(), ["1", "close"]],
    ["a refused status", 404, {}, () => {}, ["error", "close"]],
    ["close() in the listener of the error", 404, {}, (client) => void client.on("error", () => client.close()), ["error", "close"]],
    ["the last retry", 200, { maxRetries: 0 }, () => {}, ["1", "close"]],
  ];
  for (const [name, status, options, act, expected] of ways) {
    it(`gives one close event when close() follows ${name}`, { timeout: 2000 }, async (t) => {
      const { client, events } = start(t, status, "data: 1\n\n", options);
      if (status === 200) await wait();
      act(client);
      await wait();
      client.close();
      assert.deepEqual(events, expected);
    });
  }

  for (const [name, data, options] of [
    ["retryMs", "data: 1\n\n", { retryMs: 2 ** 31 }],
    ["the retry field of the server", "retry: 2147483648\ndata: 1\n\n", {}],
  ] as const) {
    it(`does not reconnect at once when ${name} is too long for a timer`, { timeout: 2000 }, async (t) => {
      const { stats } = start(t, 200, data, options);
      await wait();
      assert.equal(stats.visits, 1);
    });
  }
});

describe("SSEClient with a Headers object", () => {
  it("is refused at once instead of connecting without the headers", () => {
    let visits = 0;
    const headers = new Headers({ authorization: "Bearer token" }) as unknown as Record<string, string>;
    const fetch = async (): Promise<SSEFetchResult> => {
      visits++;
      return { status: 404, headers: {}, body: (async function* () {})() };
    };
    assert.throws(() => new SSEClient("http://localhost/", { headers, fetch }), { code: "ERR_VALIDATION", message: "headers must be a plain object" });
    assert.equal(visits, 0);
  });
});

describe("SSEClient that closes by itself", () => {
  for (const [name, status, options] of [
    ["a refused status", 404, {}],
    ["the last retry", 500, { maxRetries: 0 }],
  ] as const) {
    it(`is closed as soon as the error event of ${name} has ended`, { timeout: 2000 }, async (t) => {
      const client = new SSEClient("http://localhost/", { ...options, fetch: async () => ({ status, headers: {}, body: (async function* () {})() }) });
      t.after(() => client.close());
      const state = await new Promise((resolve) => client.on("error", () => queueMicrotask(() => resolve(client.state))));
      assert.equal(state, "closed");
    });
  }
});

describe("SSEClient with a close listener that throws", () => {
  for (const [name, status, options] of [
    ["a refused status", 404, ""],
    ["the last retry", 500, "maxRetries: 0,"],
  ] as const) {
    it(`reports the exception after ${name}`, { timeout: 5000 }, async () => {
      const script = `import { SSEClient } from "${new URL("../../src/sse/client.ts", import.meta.url)}";
        process.on("uncaughtException", (err) => console.log("uncaught", err.message));
        const fetch = async () => ({ status: ${status}, headers: {}, body: (async function* () {})() });
        const client = new SSEClient("http://localhost/", { ${options} fetch });
        client.on("error", (err) => console.log("error", err.message));
        client.on("close", () => { console.log("close"); throw new Error("from close"); });`;
      const { stdout } = await promisify(execFile)(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script]);
      assert.deepEqual(stdout.trim().split("\n"), [`error SSE connection failed with status ${status}`, "close", "uncaught from close"]);
    });
  }
});
