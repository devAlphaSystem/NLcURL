import { describe, it } from "node:test";
import { strict as assert } from "node:assert";
import { happyEyeballsConnect } from "../../src/utils/happy-eyeballs.js";

describe("happyEyeballsConnect with an aborted signal", () => {
  it("starts no timer that would keep the process alive", async (t) => {
    const timers = t.mock.method(globalThis, "setTimeout");
    await assert.rejects(happyEyeballsConnect({ host: "127.0.0.1", port: 1, signal: AbortSignal.abort() }), { message: "Connection aborted" });
    assert.equal(timers.mock.callCount(), 0);
  });
});
