import { describe, it, type TestContext } from "node:test";
import { strict as assert } from "node:assert";
import { execFile } from "node:child_process";
import { once } from "node:events";
import * as fs from "node:fs";
import * as http from "node:http";
import * as https from "node:https";
import * as net from "node:net";
import type { AddressInfo } from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { promisify } from "node:util";
import { createSelfSignedCert } from "../helpers/self-signed.js";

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

describe("Integration: CLI URL scheme", () => {
  it("refuses another scheme before anything connects", async (t) => {
    let connections = 0;
    const proxy = net.createServer((socket) => {
      connections++;
      socket.destroy();
    });
    proxy.listen(0, "127.0.0.1");
    await once(proxy, "listening");
    t.after(() => proxy.close());
    const env = { ...process.env, no_proxy: "", NO_PROXY: "", all_proxy: "", https_proxy: "", http_proxy: "", HTTP_PROXY: "", HTTPS_PROXY: "", ALL_PROXY: `http://127.0.0.1:${(proxy.address() as AddressInfo).port}` };
    const cli = (...args: string[]) => run(process.execPath, ["--import", "tsx", "src/cli/index.ts", ...args], { timeout: 15000, env });
    await Promise.all([assert.rejects(cli("-v", "-H", "X-Secret: s", "-d", "secret", "-b", "secret=1", "ftp://host.test/"), { code: 1, stdout: "", stderr: "nlcurl: Unsupported URL protocol: ftp:\n" }), assert.rejects(cli("GOPHER://host.test/"), { code: 1, stdout: "", stderr: "nlcurl: Unsupported URL protocol: gopher:\n" })]);
    assert.equal(connections, 0);
    await assert.rejects(cli("host.test"), { code: 1 });
    assert.equal(connections, 1);
  });

  it("accepts HTTP:// in capitals, and uses https for a host with a port", async (t) => {
    const answer: http.RequestListener = (req, res) => void res.writeHead(200, { connection: "close" }).end(req.url);
    const servers = [http.createServer(answer), https.createServer(createSelfSignedCert(), answer)];
    const ports = [];
    for (const server of servers) {
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      t.after(() => server.close());
      ports.push((server.address() as AddressInfo).port);
    }
    const outputs = await Promise.all([`HTTP://127.0.0.1:${ports[0]}/plain`, `localhost:${ports[1]}/secure`].map((url) => run(process.execPath, ["--import", "tsx", "src/cli/index.ts", "-k", url], { timeout: 15000, env: { ...process.env, NO_PROXY: "*" } })));
    assert.deepEqual(
      outputs.map(({ stdout }) => stdout),
      ["/plain\n", "/secure\n"],
    );
  });
});

describe("Integration: CLI warnings", () => {
  it("prints nothing to stderr for an https address", async (t) => {
    const server = https.createServer(createSelfSignedCert(), (_req, res) => {
      res.setHeader("connection", "close");
      res.end("ok");
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    t.after(() => {
      server.close();
      server.closeAllConnections();
    });
    const url = `https://127.0.0.1:${(server.address() as AddressInfo).port}/`;
    const { stdout, stderr } = await run(process.execPath, ["--import", "tsx", "src/cli/index.ts", "-k", "-s", url], { timeout: 15000, env: { ...process.env, NO_PROXY: "*" } });
    assert.deepEqual([stdout, stderr], ["ok\n", ""]);
  });
});

describe("Integration: CLI cookies", () => {
  it("sends the cookies of -H and -b again after a redirect on the same origin, and keeps the file cookies of -c to their path", async (t) => {
    const cookies: Record<string, string | undefined> = {};
    const encodings: Array<string | string[] | undefined> = [];
    const server = http.createServer((req, res) => {
      cookies[req.url!] = req.headers.cookie;
      encodings.push(req.headers["accept-encoding"]);
      res.setHeader("connection", "close");
      if (req.url === "/start") res.writeHead(302, { location: "/end", "set-cookie": "step=B; Path=/start" });
      res.end();
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "nlcurl-cli-"));
    t.after(() => {
      server.close();
      server.closeAllConnections();
      fs.rmSync(directory, { recursive: true });
    });
    const file = path.join(directory, "cookies.txt");
    fs.writeFileSync(file, "# Netscape HTTP Cookie File\n127.0.0.1\tfalse\t/start\tFALSE\t0\tstep\tA\n127.0.0.1\tfalse\t/other\tFALSE\t0\tkept\tv\n");
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/start`;
    await run(process.execPath, ["--import", "tsx", "src/cli/index.ts", "-H", "Cookie: h=1", "-H", "Accept-Encoding: identity", "--compressed", "-b", "caller=1", "-c", file, url], { timeout: 15000, env: { ...process.env, NO_PROXY: "*" } });
    assert.deepEqual(cookies, { "/start": "h=1; caller=1; step=A", "/end": "h=1; caller=1" });
    assert.deepEqual(encodings, ["identity", "identity"]);
    assert.equal(fs.readFileSync(file, "utf8"), "# Netscape HTTP Cookie File\n127.0.0.1\tFALSE\t/start\tFALSE\t0\tstep\tB\tFALSE\n127.0.0.1\tFALSE\t/other\tFALSE\t0\tkept\tv\tFALSE\n");
  });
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
