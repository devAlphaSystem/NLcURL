import { describe, it, type TestContext } from "node:test";
import { strict as assert } from "node:assert";
import { execFile } from "node:child_process";
import { once } from "node:events";
import * as http from "node:http";
import type { AddressInfo } from "node:net";
import { promisify } from "node:util";

const run = promisify(execFile);

/** Run the CLI against a local server that answers with the given body. Returns stdout and the request the server saw. */
async function runCli(t: TestContext, args: string[], responseBody: Buffer | string = "") {
  let method: string | undefined;
  let contentType: string | undefined;
  let body = "";
  const server = http.createServer(async (req, res) => {
    method = req.method;
    contentType = req.headers["content-type"];
    for await (const chunk of req) body += chunk;
    res.setHeader("connection", "close");
    res.end(responseBody);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => {
    server.close();
    server.closeAllConnections();
  });
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
  const { stdout } = await run(process.execPath, ["--import", "tsx", "src/cli/index.ts", ...args, url], {
    encoding: "buffer",
    timeout: 15000,
    env: { ...process.env, NO_PROXY: "*" },
  });
  return { stdout, method, contentType, body };
}

describe("Integration: CLI output", () => {
  it("writes a binary body to stdout unchanged", async (t) => {
    const binary = Buffer.concat([Buffer.from([0x00, 0xff, 0xfe, 0x80]), Buffer.alloc(4100, 0xe9)]);
    const { stdout } = await runCli(t, [], binary);
    assert.ok(stdout.equals(binary));
  });

  it("ends a text body with a newline", async (t) => {
    const { stdout } = await runCli(t, [], "text");
    assert.equal(stdout.toString(), "text\n");
  });
});

describe("Integration: CLI arguments", () => {
  it("accepts joined short flags", async (t) => {
    const { stdout, method } = await runCli(t, ["-siXPUT"], "text");
    assert.equal(method, "PUT");
    assert.match(stdout.toString(), / 200 [^]*\n\ntext\n$/);
  });

  it("reports an unknown flag without sending the request", async (t) => {
    let requests = 0;
    const server = http.createServer((_req, res) => {
      requests++;
      res.end();
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    t.after(() => server.close());
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
    const result = run(process.execPath, ["--import", "tsx", "src/cli/index.ts", "--silent", "--nosuchflag", url], { timeout: 15000 });
    await assert.rejects(result, { code: 1, stdout: "", stderr: "Error: Unknown flag --nosuchflag. Use --help for usage.\n" });
    assert.equal(requests, 0);
  });
});

describe("Integration: CLI message of a failed request", () => {
  for (const [args, shown] of [
    [["-sS"], true],
    [["--show-error", "-s"], true],
    [["-S"], true],
    [["-s"], false],
  ] as const) {
    it(`${shown ? "prints" : "hides"} it with ${args.join(" ")}`, async (t) => {
      const server = http.createServer((req) => req.socket.destroy());
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      t.after(() => server.close());
      const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
      const result = run(process.execPath, ["--import", "tsx", "src/cli/index.ts", ...args, url], { timeout: 15000, env: { ...process.env, NO_PROXY: "*" } });
      await assert.rejects(result, { code: 1, stdout: "", stderr: shown ? /^nlcurl: .+\n$/ : "" });
    });
  }
});

describe("Integration: CLI request data", () => {
  it("joins repeated data flags in order and sends the form content type", async (t) => {
    const { method, contentType, body } = await runCli(t, ["-d", "a=1", "--data-raw", "b=2", "--data=c=3"]);
    assert.equal(method, "POST");
    assert.equal(contentType, "application/x-www-form-urlencoded");
    assert.equal(body, "a=1&b=2&c=3");
  });

  it("keeps a content type given with -H in any letter case", async (t) => {
    const { contentType } = await runCli(t, ["-H", "CONTENT-TYPE: application/json", "-d", "{}"]);
    assert.equal(contentType, "application/json");
  });
});
