/**
 * Unit tests for src/tls/stealth/certificate.ts and the server checks of both stealth handshakes.
 * All certificates are synthetic. The trusted roots of the tests replace the bundled list, except in the session tests.
 */
import { describe, it, type TestContext } from "node:test";
import { strict as assert } from "node:assert";
import { constants, createCipheriv, createHash, createHmac, generateKeyPairSync, randomBytes, sign, X509Certificate, type KeyObject } from "node:crypto";
import { once } from "node:events";
import * as https from "node:https";
import * as net from "node:net";
import * as tls from "node:tls";
import { brotliCompressSync, deflateSync } from "node:zlib";
import { NLcURLSession } from "../../src/core/session.js";
import { getProfile } from "../../src/fingerprints/database.js";
import { buildClientHello } from "../../src/tls/stealth/client-hello.js";
import { performHandshake, processServerMessage, type HandshakeResult, type ServerFlight } from "../../src/tls/stealth/handshake.js";
import { createTLS12RecordCrypto, readServerFinished } from "../../src/tls/stealth/tls12-handshake.js";
import { attribute, createCertificate, der, extension, type TestCertificate } from "../helpers/self-signed.js";

const root = createCertificate("Test Root", { ca: true });
/** Same name as the root, but another key. */
const impostor = createCertificate("Test Root", { ca: true });
const intermediate = createCertificate("Test Intermediate", { ca: true, issuer: root });
const leaf = createCertificate("localhost", { host: "localhost", issuer: intermediate });
const forgedLeaf = createCertificate("localhost", { host: "localhost", issuer: impostor });
const selfSigned = createCertificate("localhost", { host: "localhost" });
const otherHost = createCertificate("other.test", { host: "other.test", issuer: root });
/** The root's name and key, signed by another root. */
const otherRoot = createCertificate("Other Root", { ca: true });
const crossSigned = createCertificate("Test Root", { ca: true, issuer: otherRoot, keys: root.keys });

const WRONG_PIN = `sha256//${Buffer.alloc(32).toString("base64")}`;
const INVALID_SIGNATURE = { name: "TLSError", code: "ERR_TLS", alertCode: 42, message: "Certificate chain verification failed: invalid signature" };
const VERSIONS = ["TLSv1.2", "TLSv1.3"] as const;

function pinOf(certificate: TestCertificate): string {
  return `sha256//${createHash("sha256")
    .update(certificate.keys.publicKey.export({ type: "spki", format: "der" }))
    .digest("base64")}`;
}

function serverOptions(version: tls.SecureVersion, chain: TestCertificate[]): tls.TlsOptions {
  return {
    key: chain[0]!.keys.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    cert: chain.map(({ cert }) => cert).join(""),
    minVersion: version,
    maxVersion: version,
    ecdhCurve: version === "TLSv1.2" ? "prime256v1" : "X25519",
  };
}

async function listen(t: TestContext, server: net.Server): Promise<number> {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  return (server.address() as net.AddressInfo).port;
}

function uint(value: number, size: number): Buffer {
  const out = Buffer.alloc(size);
  out.writeUIntBE(value, 0, size);
  return out;
}

/** Put a big-endian length of the given size before the data. */
function vector(size: number, ...data: Buffer[]): Buffer {
  const body = Buffer.concat(data);
  return Buffer.concat([uint(body.length, size), body]);
}

function message(type: number, ...body: Buffer[]): Buffer {
  return Buffer.concat([Buffer.from([type]), vector(3, ...body)]);
}

describe("stealth session with a chain whose signature is invalid", () => {
  for (const version of VERSIONS) {
    it(`is refused on ${version} before the request is sent`, { timeout: 5000 }, async (t) => {
      const names = new X509Certificate(forgedLeaf.cert);
      assert.equal(names.checkIssued(new X509Certificate(root.cert)), true);
      assert.equal(names.checkPrivateKey(forgedLeaf.keys.privateKey), true);

      let requests = 0;
      const server = https.createServer(serverOptions(version, [forgedLeaf, root]), (_req, res) => {
        requests++;
        res.end("ok");
      });
      server.on("tlsClientError", () => {});
      const url = `https://localhost:${await listen(t, server)}/`;
      const request = async (insecure: boolean) => {
        const session = new NLcURLSession({ stealth: true, insecure, dns: { httpsRR: false } });
        t.after(() => session.close());
        return (await session.get(url)).status;
      };

      await assert.rejects(request(false), INVALID_SIGNATURE);
      assert.equal(requests, 0);
      assert.equal(await request(true), 200);
      assert.equal(requests, 1);
    });
  }
});

/** Run the handshake of the stealth engine. The socket closes after the test. */
async function handshake(t: TestContext, port: number, options: { roots?: TestCertificate[]; insecure?: boolean; pin?: string; host?: string }): Promise<HandshakeResult> {
  const socket = net.connect(port, "127.0.0.1");
  socket.on("error", () => {});
  t.after(() => socket.destroy());
  await once(socket, "connect");
  const roots = (options.roots ?? [root]).map(({ cert }) => cert);
  try {
    return await performHandshake(socket, getProfile("chrome136")!, options.host ?? "localhost", options.insecure ?? false, options.pin, undefined, roots);
  } catch (err) {
    socket.destroy();
    throw err;
  }
}

/** Forward to a TLS 1.2 server, but cut its first flight inside the header of ServerHello, inside the Certificate and inside the next header. */
function reframe(t: TestContext, port: number): Promise<number> {
  const proxy = net.createServer((client) => {
    const upstream = net.connect(port, "127.0.0.1");
    let held: Buffer | null = Buffer.alloc(0);
    client.on("error", () => {});
    client.on("data", (chunk: Buffer) => upstream.write(chunk));
    client.on("close", () => upstream.destroy());
    upstream.on("error", () => {});
    upstream.on("data", (chunk: Buffer) => {
      if (!held) return void client.write(chunk);
      held = Buffer.concat([held, chunk]);
      const fragments: Buffer[] = [];
      for (let at = 0; at + 5 <= held.length; at += 5 + held.readUInt16BE(at + 3)) fragments.push(held.subarray(at + 5, at + 5 + held.readUInt16BE(at + 3)));
      const flight = Buffer.concat(fragments);
      if (!flight.subarray(-4).equals(Buffer.from([14, 0, 0, 0]))) return;
      held = null;
      const certificateStart = 4 + flight.readUIntBE(1, 3);
      const certificateEnd = certificateStart + 4 + flight.readUIntBE(certificateStart + 1, 3);
      assert.equal(flight[certificateStart], 11);
      const cuts = [0, 2, certificateStart + 100, certificateEnd + 2, flight.length];
      for (let at = certificateStart + 100 + 16384; at < certificateEnd; at += 16384) cuts.push(at);
      cuts.sort((a, b) => a - b);
      for (let i = 1; i < cuts.length; i++) client.write(Buffer.concat([Buffer.from([22, 3, 3]), vector(2, flight.subarray(cuts[i - 1], cuts[i]))]));
    });
  });
  return listen(t, proxy);
}

describe("stealth handshake with a chain to a trusted root", () => {
  const cases: Array<[string, tls.SecureVersion, TestCertificate[], TestCertificate[]]> = [
    ["without the root", "TLSv1.3", [leaf, intermediate], [root]],
    ["with the root", "TLSv1.2", [leaf, intermediate, root], [root]],
    ["with a cross-signed root that is not needed", "TLSv1.3", [leaf, intermediate, crossSigned], [root]],
    ["through a cross-signed root", "TLSv1.2", [leaf, intermediate, crossSigned], [otherRoot]],
    ["after a trusted root with the same name and another key", "TLSv1.3", [leaf, intermediate], [impostor, root]],
  ];
  for (const [name, version, chain, roots] of cases) {
    it(`accepts a ${version} chain ${name}`, { timeout: 5000 }, async (t) => {
      const server = tls.createServer(serverOptions(version, chain));
      const accepted = once(server, "secureConnection");
      let port = await listen(t, server);
      if (version === "TLSv1.2") port = await reframe(t, port);
      assert.equal((await handshake(t, port, { roots })).version, version);
      const [peer] = (await accepted) as [tls.TLSSocket];
      peer.on("error", () => {});
    });
  }

  for (const version of VERSIONS) {
    for (const [name, chain] of [
      ["alone", [forgedLeaf]],
      ["with its CA", [forgedLeaf, impostor]],
    ] as const) {
      it(`refuses a ${version} leaf ${name} when its CA only has the name of a trusted root`, { timeout: 5000 }, async (t) => {
        const server = tls.createServer(serverOptions(version, [...chain]));
        server.on("tlsClientError", () => {});
        await assert.rejects(handshake(t, await listen(t, server), {}), INVALID_SIGNATURE);
      });
    }
  }
});

describe("stealth handshake with an IP address", () => {
  const address = (last: number) => createCertificate("server", { issuer: root, names: [der(0x87, Buffer.from([127, 0, 0, last]))] });
  for (const version of VERSIONS) {
    it(`accepts a trusted ${version} certificate for the address, and refuses one for another address`, { timeout: 5000 }, async (t) => {
      const connect = async (last: number) => {
        const server = tls.createServer(serverOptions(version, [address(last)]), (peer) => peer.on("error", () => {}));
        server.on("tlsClientError", () => {});
        return handshake(t, await listen(t, server), { host: "127.0.0.1" });
      };
      assert.equal((await connect(1)).version, version);
      await assert.rejects(connect(2), { name: "TLSError", alertCode: 42, message: "Certificate hostname mismatch: expected 127.0.0.1" });
    });
  }
});

describe("stealth request to a TLS 1.2 server with a Certificate message over 16 KB", () => {
  it("gets the answer", { timeout: 5000 }, async (t) => {
    const filler = extension("2b06010401848d1f01", der(0x04, Buffer.alloc(17 * 1024, 0x55)), false);
    const large = createCertificate("localhost", { host: "localhost", extensions: [filler] });
    assert.ok(large.der.length > 16384);
    const server = https.createServer(serverOptions("TLSv1.2", [large]), (_req, res) => res.end("ok"));
    const url = `https://localhost:${await reframe(t, await listen(t, server))}/`;
    const session = new NLcURLSession({ stealth: true, insecure: true, timeout: 3000, dns: { httpsRR: false } });
    t.after(() => session.close());
    const response = await session.get(url);
    assert.deepEqual([response.status, response.text()], [200, "ok"]);
  });
});

describe("last flight of a TLS 1.2 server", () => {
  const key = randomBytes(16);
  const iv = randomBytes(4);
  const verifyData = randomBytes(12);

  /** Encrypt a record as in RFC 5288 section 3. */
  function protect(sequence: number, type: number, plaintext: Buffer) {
    const nonce = Buffer.concat([Buffer.alloc(4), uint(sequence, 4)]);
    const cipher = createCipheriv("aes-128-gcm", key, Buffer.concat([iv, nonce]));
    cipher.setAAD(Buffer.concat([nonce, Buffer.from([type, 3, 3]), uint(plaintext.length, 2)]));
    return { type, version: 0x0303, fragment: Buffer.concat([nonce, cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]) };
  }

  function read(...records: Array<{ type: number; version: number; fragment: Buffer }>): Promise<bigint> {
    const reader = { read: async () => records.shift() ?? assert.fail("The client read past the last record") };
    return readServerFinished(reader, createTLS12RecordCrypto("aes-128-gcm", key, iv), () => verifyData);
  }

  const changeCipherSpec = { type: 20, version: 0x0303, fragment: Buffer.from([1]) };
  const finished = message(20, verifyData);

  it("accepts a Finished in two records and counts both", async () => {
    assert.equal(await read(changeCipherSpec, protect(0, 22, finished.subarray(0, 3)), protect(1, 22, finished.subarray(3))), 2n);
  });

  it("refuses a Finished with another length", async () => {
    await assert.rejects(read(changeCipherSpec, protect(0, 22, message(20, verifyData, Buffer.alloc(1)))), { name: "TLSError", alertCode: 50, message: "Malformed Finished message" });
  });

  it("refuses application data and a Finished before ChangeCipherSpec", async () => {
    await assert.rejects(read({ type: 23, version: 0x0303, fragment: Buffer.from("data") }), { name: "TLSError", alertCode: 10 });
    await assert.rejects(read({ type: 22, version: 0x0303, fragment: finished }), { name: "TLSError", alertCode: 10 });
  });

  it("refuses a second ChangeCipherSpec", async () => {
    await assert.rejects(read(changeCipherSpec, changeCipherSpec), { name: "TLSError", alertCode: 10, message: "Invalid ChangeCipherSpec" });
  });
});

describe("stealth key exchange", () => {
  const rsa = createCertificate("localhost", { host: "localhost", issuer: root, keys: generateKeyPairSync("rsa", { modulusLength: 2048 }) });

  /** GET from a local server and return the status, body, and the protocol and key exchange that the server saw. */
  async function request(t: TestContext, impersonate: string, version: tls.SecureVersion, options: tls.TlsOptions) {
    const { ecdhCurve: _, ...base } = serverOptions(version, [rsa]);
    const server = https.createServer({ ...base, ...options }, (req, res) => {
      const socket = req.socket as tls.TLSSocket;
      res.end(`${socket.getProtocol()} ${socket.getCipher().standardName}`);
    });
    const session = new NLcURLSession({ stealth: true, insecure: true, impersonate, timeout: 3000, dns: { httpsRR: false } });
    t.after(() => session.close());
    const response = await session.get(`https://localhost:${await listen(t, server)}/`);
    return [response.status, response.text()];
  }

  const tls12: Array<[string, string | undefined]> = [];
  for (const profile of ["chrome136", "edge136", "firefox138", "safari182", "tor145"]) tls12.push([profile, "X25519"], [profile, undefined]);
  for (const curve of ["prime256v1", "secp384r1", "secp521r1"]) tls12.push(["firefox138", curve]);
  for (const [profile, curve] of tls12) {
    it(`works on TLS 1.2 as ${profile} with ${curve ?? "the default curves of Node"}`, { timeout: 5000 }, async (t) => {
      const [status, body] = await request(t, profile, "TLSv1.2", { ciphers: "ECDHE-RSA-AES128-GCM-SHA256", ...(curve ? { ecdhCurve: curve } : {}) });
      assert.deepEqual([status, body], [200, "TLSv1.2 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]);
    });
  }

  const retries: Array<[string, string, string]> = [
    ["chrome136", "prime256v1", "TLS_AES_128_GCM_SHA256"],
    ["chrome136", "secp384r1", "TLS_AES_256_GCM_SHA384"],
    ["firefox138", "secp521r1", "TLS_AES_128_GCM_SHA256"],
  ];
  for (const [profile, curve, cipher] of retries) {
    it(`works on TLS 1.3 as ${profile} after a HelloRetryRequest for ${curve}`, { timeout: 5000 }, async (t) => {
      assert.deepEqual(await request(t, profile, "TLSv1.3", { ecdhCurve: curve, ciphers: cipher }), [200, `TLSv1.3 ${cipher}`]);
    });
  }
});

describe("stealth HelloRetryRequest with a cookie", () => {
  const RETRY_RANDOM = Buffer.from("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c", "hex");
  const record = (type: number, fragment: Buffer) => Buffer.concat([Buffer.from([type, 3, 3]), vector(2, fragment)]);
  const field = (type: number, data: Buffer) => Buffer.concat([uint(type, 2), vector(2, data)]);

  /** Split a ClientHello into the bytes before the extensions, and the extensions by order. */
  function parse(hello: Buffer) {
    let at = 4 + 34;
    const sessionId = hello.subarray(at + 1, at + 1 + hello[at]!);
    at += 1 + hello[at]!;
    at += 2 + hello.readUInt16BE(at);
    at += 1 + hello[at]!;
    const start = hello.subarray(4, at);
    const extensions: Array<{ type: number; data: Buffer }> = [];
    for (at += 2; at < hello.length; at += 4 + hello.readUInt16BE(at + 2)) extensions.push({ type: hello.readUInt16BE(at), data: hello.subarray(at + 4, at + 4 + hello.readUInt16BE(at + 2)) });
    return { sessionId, start, extensions };
  }

  it("sends the same hello with the cookie and one new key share, and refuses a second request", { timeout: 5000 }, async (t) => {
    const server = net.createServer();
    const port = await listen(t, server);
    const cookie = vector(2, Buffer.from([1, 0, 2, 0xff]));
    const retry = (sessionId: Buffer) => message(2, Buffer.from([3, 3]), RETRY_RANDOM, vector(1, sessionId), Buffer.from([0x13, 0x01, 0]), vector(2, field(0x2b, Buffer.from([3, 4])), field(0x2c, cookie), field(0x33, Buffer.from([0, 0x18]))));

    const connected = once(server, "connection") as Promise<[net.Socket]>;
    const records = (async () => {
      const [peer] = await connected;
      peer.on("error", () => {});
      const seen: Array<{ type: number; version: number; fragment: Buffer }> = [];
      let received = Buffer.alloc(0);
      peer.on("data", (chunk: Buffer) => {
        received = Buffer.concat([received, chunk]);
        while (received.length >= 5 && received.length >= 5 + received.readUInt16BE(3)) {
          const end = 5 + received.readUInt16BE(3);
          seen.push({ type: received[0]!, version: received.readUInt16BE(1), fragment: received.subarray(5, end) });
          received = received.subarray(end);
          if (seen.at(-1)!.type === 22) peer.write(Buffer.concat([record(22, retry(parse(seen[0]!.fragment).sessionId)), record(20, Buffer.from([1]))]));
        }
      });
      await once(peer, "close");
      return seen;
    })();
    await assert.rejects(handshake(t, port, {}), { name: "TLSError", alertCode: 10, message: "Received second HelloRetryRequest" });

    const seen = await records;
    assert.deepEqual(
      seen.map(({ type, version }) => [type, version]),
      [
        [22, 0x0301],
        [20, 0x0303],
        [22, 0x0303],
      ],
    );
    const [first, second] = [parse(seen[0]!.fragment), parse(seen[2]!.fragment)];
    assert.ok(second.start.equals(first.start));
    const changed = (type: number) => type === 0x2c || type === 0x33;
    assert.deepEqual(
      second.extensions.filter(({ type }) => !changed(type)),
      first.extensions.filter(({ type }) => !changed(type)),
    );
    assert.deepEqual(
      second.extensions.filter(({ type }) => type === 0x2c).map(({ data }) => data),
      [cookie],
    );
    const shares = second.extensions.filter(({ type }) => type === 0x33).map(({ data }) => data);
    assert.equal(shares.length, 1);
    assert.deepEqual([shares[0]!.length, shares[0]!.subarray(0, 7).toString("hex")], [2 + 4 + 97, "00650018006104"]);
  });
});

describe("stealth TLS 1.2 server flight", () => {
  type Build = (sign: (key: KeyObject) => Buffer) => Buffer[];

  /** Answer a ClientHello with a ServerHello and the given messages. Resolves with the bytes that the client sends next. */
  async function script(t: TestContext, build: Build, { marker = "", scheme = 0x0403, digest = "sha256" } = {}): Promise<{ port: number; answer: Promise<Buffer> }> {
    const server = net.createServer();
    const port = await listen(t, server);
    const answer = (async () => {
      const [peer] = (await once(server, "connection")) as [net.Socket];
      peer.on("error", () => {});
      let received = Buffer.alloc(0);
      let helloEnd = 0;
      peer.on("data", (chunk: Buffer) => {
        received = Buffer.concat([received, chunk]);
        if (helloEnd > 0) return void peer.destroy();
        if (received.length < 5 || received.length < 5 + received.readUInt16BE(3)) return;
        helloEnd = 5 + received.readUInt16BE(3);
        const clientRandom = received.subarray(11, 43);
        const serverRandom = Buffer.concat([randomBytes(32 - marker.length / 2), Buffer.from(marker, "hex")]);
        const point = generateKeyPairSync("ec", { namedCurve: "prime256v1" }).publicKey.export({ type: "spki", format: "der" }).subarray(-65);
        const params = Buffer.concat([Buffer.from([3, 0, 23]), vector(1, point)]);
        const serverHello = message(2, Buffer.from([3, 3]), serverRandom, Buffer.from([0, 0xc0, 0x2b, 0]));
        const messages = build((key) => message(12, params, uint(scheme, 2), vector(2, sign(digest, Buffer.concat([clientRandom, serverRandom, params]), key))));
        for (const part of [serverHello, ...messages]) peer.write(Buffer.concat([Buffer.from([22, 3, 3]), vector(2, part)]));
      });
      await once(peer, "close");
      return received.subarray(helloEnd);
    })();
    return { port, answer };
  }

  const certificate = (...chain: TestCertificate[]) => message(11, vector(3, ...chain.map(({ der }) => vector(3, der))));
  const done = message(14);
  const own = leaf.keys.privateKey;

  it("sends ClientKeyExchange after a complete flight", { timeout: 5000 }, async (t) => {
    const { port, answer } = await script(t, (keyExchange) => [certificate(leaf, intermediate), keyExchange(own), done]);
    await assert.rejects(handshake(t, port, {}), { name: "TLSError" });
    const sent = await answer;
    assert.deepEqual([sent[0], sent[5]], [22, 16]);
  });

  const cases: Array<[string, { insecure?: boolean; pin?: string }, Build, { alertCode: number; message: string }]> = [
    ["ServerKeyExchange without a Certificate", {}, (keyExchange) => [keyExchange(own), done], { alertCode: 10, message: "Expected Certificate, got ServerKeyExchange" }],
    ["ServerKeyExchange without a Certificate, with insecure and a pin", { insecure: true, pin: pinOf(leaf) }, (keyExchange) => [keyExchange(own), done], { alertCode: 10, message: "Expected Certificate, got ServerKeyExchange" }],
    ["ServerHelloDone without a Certificate", { insecure: true }, () => [done], { alertCode: 10, message: "Expected Certificate, got ServerHelloDone" }],
    ["ServerHelloDone without a ServerKeyExchange", { insecure: true }, () => [certificate(leaf), done], { alertCode: 10, message: "Expected ServerKeyExchange, got ServerHelloDone" }],
    ["a second Certificate", { insecure: true }, () => [certificate(leaf), certificate(selfSigned)], { alertCode: 10, message: "Expected ServerKeyExchange, got Certificate" }],
    ["a CompressedCertificate", { insecure: true }, () => [message(25)], { alertCode: 10, message: "Expected Certificate, got CompressedCertificate" }],
    ["an empty certificate list, with insecure and a pin", { insecure: true, pin: pinOf(leaf) }, () => [certificate()], { alertCode: 50, message: "Server sent empty certificate chain" }],
    ["a pinned certificate without its private key, with insecure", { insecure: true, pin: pinOf(leaf) }, (keyExchange) => [certificate(leaf), keyExchange(selfSigned.keys.privateKey), done], { alertCode: 51, message: "ServerKeyExchange signature verification failed" }],
  ];
  for (const [name, options, build, error] of cases) {
    it(`refuses ${name} and sends nothing`, { timeout: 5000 }, async (t) => {
      const { port, answer } = await script(t, build);
      await assert.rejects(handshake(t, port, options), { name: "TLSError", ...error });
      assert.equal((await answer).length, 0);
    });
  }

  for (const [name, options, error] of [
    ["the marker of a downgrade to TLS 1.2", { marker: "444f574e47524401" }, "TLS downgrade detected"],
    ["the marker of a downgrade to an older version", { marker: "444f574e47524400" }, "TLS downgrade detected"],
    ["a valid signature with a scheme that Chrome does not offer", { scheme: 0x0603, digest: "sha512" }, "Server selected an unoffered signature scheme: 0x603"],
  ] as const) {
    it(`refuses ${name}, also with insecure, and sends nothing`, { timeout: 5000 }, async (t) => {
      const { port, answer } = await script(t, (keyExchange) => [certificate(leaf, intermediate), keyExchange(own), done], options);
      await assert.rejects(handshake(t, port, { insecure: true }), { name: "TLSError", alertCode: 47, message: error });
      assert.equal((await answer).length, 0);
    });
  }

  it("refuses a Finished that does not cover every message the client received", { timeout: 5000 }, async (t) => {
    const port = await listen(t, tls.createServer(serverOptions("TLSv1.2", [leaf, intermediate])));
    /** Forwards everything, and puts a NewSessionTicket that the server never sent before its last flight. */
    const proxy = net.createServer((client) => {
      const upstream = net.connect(port, "127.0.0.1");
      let sender = client;
      let turns = 0;
      const forward = (from: net.Socket, to: net.Socket) => {
        from.on("error", () => {});
        from.on("close", () => to.destroy());
        from.on("data", (chunk: Buffer) => {
          if (from !== sender) turns++;
          sender = from;
          if (from === upstream && turns === 3) {
            turns++;
            to.write(Buffer.concat([Buffer.from([22, 3, 3]), vector(2, message(4, uint(0, 4), vector(2, Buffer.alloc(16))))]));
          }
          to.write(chunk);
        });
      };
      forward(client, upstream);
      forward(upstream, client);
    });
    await assert.rejects(handshake(t, await listen(t, proxy), {}), { name: "TLSError", alertCode: 51, message: "Server Finished verify_data mismatch" });
  });
});

/** Sign the server context of RFC 8446 section 4.4.3 over the hash of the messages. */
function certificateVerify(scheme: number, key: KeyObject, padding: number | undefined, sent: Buffer[]): Buffer {
  const transcript = createHash("sha256").update(Buffer.concat(sent)).digest();
  const content = Buffer.concat([Buffer.alloc(64, " "), Buffer.from("TLS 1.3, server CertificateVerify\0"), transcript]);
  return message(15, uint(scheme, 2), vector(2, sign("sha256", content, { key, padding, saltLength: padding === undefined ? undefined : 32 })));
}

/** A TLS 1.3 server flight that goes message by message into the client. */
class Server {
  readonly flight: ServerFlight;
  private readonly sent: Buffer[];

  constructor(options: { profile?: string; roots?: TestCertificate[]; insecure?: boolean; pin?: string } = {}) {
    const clientHello = buildClientHello(getProfile(options.profile ?? "chrome136")!, "localhost").handshakeMessage;
    this.sent = [clientHello, message(2, randomBytes(70))];
    this.flight = {
      next: 8,
      optional: null,
      finished: false,
      clientHello,
      policy: { hostname: "localhost", insecure: options.insecure ?? false, pinnedPublicKey: options.pin, trustedRoots: (options.roots ?? [root]).map(({ cert }) => cert) },
      transcriptHash: createHash("sha256").update(Buffer.concat(this.sent)),
      hashAlgorithm: "sha256",
      serverHandshakeSecret: randomBytes(32),
      serverPublicKey: null,
      alpnProtocol: null,
    };
    this.send(message(8, vector(2)));
  }

  send(handshakeMessage: Buffer): void {
    processServerMessage(this.flight, handshakeMessage);
    this.sent.push(handshakeMessage);
  }

  verify(key: KeyObject, scheme = 0x0403, padding?: number): void {
    this.send(certificateVerify(scheme, key, padding, this.sent));
  }

  /** Send a Finished with the value of RFC 8446 section 4.4.4. */
  finish(): void {
    const label = Buffer.concat([uint(32, 2), vector(1, Buffer.from("tls13 finished")), vector(1), Buffer.from([1])]);
    const finishedKey = createHmac("sha256", this.flight.serverHandshakeSecret).update(label).digest();
    this.send(
      message(
        20,
        createHmac("sha256", finishedKey)
          .update(createHash("sha256").update(Buffer.concat(this.sent)).digest())
          .digest(),
      ),
    );
  }
}

function certificateBody(...chain: TestCertificate[]): Buffer {
  return Buffer.concat([vector(1), vector(3, ...chain.map(({ der }) => Buffer.concat([vector(3, der), vector(2)])))]);
}

const certificate = (...chain: TestCertificate[]) => message(11, certificateBody(...chain));

function compressed(body: Buffer, { algorithm = 2, length = body.length, data = brotliCompressSync(body) } = {}): Buffer {
  return message(25, uint(algorithm, 2), uint(length, 3), vector(3, data));
}

describe("stealth TLS 1.3 server flight", () => {
  it("accepts a certificate request, a certificate, its proof and Finished", () => {
    const server = new Server({ pin: pinOf(leaf) });
    server.send(message(13, vector(1), vector(2)));
    server.send(certificate(leaf, intermediate));
    server.verify(leaf.keys.privateKey);
    server.finish();
    assert.equal(server.flight.finished, true);
  });

  for (const options of [{}, { insecure: true, pin: pinOf(leaf) }]) {
    const suffix = options.insecure ? " with insecure and a pin" : "";

    it(`refuses a flight without Certificate and CertificateVerify${suffix}`, () => {
      assert.throws(() => new Server(options).finish(), { name: "TLSError", alertCode: 10, message: "Expected Certificate, got Finished" });
    });

    it(`refuses a flight without Certificate${suffix}`, () => {
      assert.throws(() => new Server(options).verify(leaf.keys.privateKey), { name: "TLSError", alertCode: 10, message: "Expected Certificate, got CertificateVerify" });
    });

    it(`refuses a flight without CertificateVerify${suffix}`, () => {
      const server = new Server(options);
      server.send(certificate(leaf, intermediate));
      assert.throws(() => server.finish(), { name: "TLSError", alertCode: 10, message: "Expected CertificateVerify, got Finished" });
    });

    it(`refuses an empty certificate list${suffix}`, () => {
      assert.throws(() => new Server(options).send(certificate()), { name: "TLSError", alertCode: 50, message: "Server sent empty certificate chain" });
    });

    it(`refuses a proof by another key${suffix}`, () => {
      const server = new Server(options);
      server.send(certificate(leaf, intermediate));
      assert.throws(() => server.verify(selfSigned.keys.privateKey), { name: "TLSError", alertCode: 51, message: "CertificateVerify signature verification failed" });
    });
  }

  it("refuses a second certificate after the first one", () => {
    const server = new Server({ insecure: true });
    server.send(certificate(leaf));
    assert.throws(() => server.send(certificate(selfSigned)), { name: "TLSError", alertCode: 10, message: "Expected CertificateVerify, got Certificate" });
    assert.throws(() => server.send(compressed(certificateBody(selfSigned))), { name: "TLSError", alertCode: 10, message: "Expected CertificateVerify, got CompressedCertificate" });
  });

  it("refuses a Finished that does not match the transcript", () => {
    const server = new Server();
    server.send(certificate(leaf, intermediate));
    server.verify(leaf.keys.privateKey);
    for (const length of [32, 31]) assert.throws(() => server.send(message(20, Buffer.alloc(length))), { name: "TLSError", alertCode: 51, message: "Server Finished verify_data mismatch" });
    assert.equal(server.flight.finished, false);
  });

  it("refuses PKCS#1 v1.5 proofs by an RSA key and accepts RSA-PSS", () => {
    const keys = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const rsaLeaf = createCertificate("localhost", { host: "localhost", issuer: root, keys });
    const start = () => {
      const server = new Server();
      server.send(certificate(rsaLeaf));
      return server;
    };
    assert.throws(() => start().verify(keys.privateKey, 0x0401, constants.RSA_PKCS1_PADDING), { name: "TLSError", alertCode: 47, message: "Unsupported CertificateVerify signature scheme: 0x401" });
    assert.throws(() => start().verify(keys.privateKey, 0x0403, constants.RSA_PKCS1_PADDING), { name: "TLSError", alertCode: 47 });
    const server = start();
    server.verify(keys.privateKey, 0x0804, constants.RSA_PKCS1_PSS_PADDING);
    server.finish();
    assert.equal(server.flight.finished, true);
  });
});

describe("stealth TLS 1.3 proof by an EC key", () => {
  it("is refused under the name of an RSA-PSS scheme, before the signature is checked", () => {
    const server = new Server();
    server.send(certificate(leaf, intermediate));
    assert.throws(() => server.verify(leaf.keys.privateKey, 0x0804), { name: "TLSError", alertCode: 47, message: "CertificateVerify scheme 0x804 does not match the key of the certificate" });
  });

  it("is refused when the curve is not the one of the scheme", () => {
    const keys = generateKeyPairSync("ec", { namedCurve: "secp384r1" });
    const server = new Server();
    server.send(certificate(createCertificate("localhost", { host: "localhost", issuer: root, keys })));
    assert.throws(() => server.verify(keys.privateKey, 0x0403), { name: "TLSError", alertCode: 47, message: "CertificateVerify scheme 0x403 does not match the key of the certificate" });
  });
});

describe("stealth path length limit", () => {
  const limited = createCertificate("Limited CA", { ca: true, issuer: root, pathLength: 0 });
  const child = createCertificate("Child CA", { ca: true, issuer: limited });
  const rollover = createCertificate("Limited CA", { ca: true, issuer: limited });
  const belowChild = createCertificate("localhost", { host: "localhost", issuer: child });
  const belowRollover = createCertificate("localhost", { host: "localhost", issuer: rollover });
  const EXCEEDED = { name: "TLSError", alertCode: 42, message: "Certificate chain verification failed: path length constraint exceeded" };

  for (const version of VERSIONS) {
    it(`refuses a ${version} chain with one CA too many`, { timeout: 5000 }, async (t) => {
      const server = tls.createServer(serverOptions(version, [belowChild, child, limited]));
      server.on("tlsClientError", () => {});
      await assert.rejects(handshake(t, await listen(t, server), {}), EXCEEDED);
    });
  }

  it("also applies to a trusted root", () => {
    const limitedRoot = createCertificate("Limited Root", { ca: true, pathLength: 0 });
    const ca = createCertificate("Child CA", { ca: true, issuer: limitedRoot });
    assert.throws(() => new Server({ roots: [limitedRoot] }).send(certificate(createCertificate("localhost", { host: "localhost", issuer: ca }), ca)), EXCEEDED);
  });

  it("does not count the leaf or a certificate for a new key of the same CA", () => {
    new Server().send(certificate(belowRollover, rollover, limited));
  });
});

describe("stealth name constraints", () => {
  const dns = (name: string) => der(0x82, Buffer.from(name));
  const ip = (...bytes: number[]) => der(0x87, Buffer.from(bytes));
  const subtree = (base: Buffer) => der(0x30, base);
  const constraints = ({ permitted = [], excluded = [] }: { permitted?: Buffer[]; excluded?: Buffer[] }) => extension("551d1e", der(0x30, ...(permitted.length > 0 ? [der(0xa0, ...permitted.map(subtree))] : []), ...(excluded.length > 0 ? [der(0xa1, ...excluded.map(subtree))] : [])));
  const ORGANIZATION = "55040a";
  const directory = (...parts: Buffer[]) => der(0xa4, der(0x30, ...parts));

  /** Send a leaf for the names below one CA for each set of constraints. */
  function send(limits: Buffer[], leafOptions: Parameters<typeof createCertificate>[1], roots = [root]): void {
    let issuer = root;
    const chain: TestCertificate[] = [];
    for (const [i, limit] of limits.entries()) {
      issuer = createCertificate(`CA ${i}`, { ca: true, issuer, extensions: [limit] });
      chain.unshift(issuer);
    }
    new Server({ roots }).send(certificate(createCertificate("localhost", { issuer, ...leafOptions }), ...chain));
  }

  const violated = "name constraint violated";
  const unusable = "invalid or unsupported certificate constraint";
  const refused: Array<[string, Buffer[], Parameters<typeof createCertificate>[1], string]> = [
    ["a second name outside the permitted domain", [constraints({ permitted: [dns("localhost")] })], { host: "localhost", names: [dns("other.test")] }, violated],
    ["a name that only ends like the permitted domain", [constraints({ permitted: [dns("localhost"), dns("example.test")] })], { host: "localhost", names: [dns("badexample.test")] }, violated],
    ["a name that a lower CA permits and a higher CA excludes", [constraints({ excluded: [dns("secret.example.test")] }), constraints({ permitted: [dns("localhost"), dns("example.test")] })], { host: "localhost", names: [dns("A.Secret.Example.Test")] }, violated],
    ["an address in an excluded subnet", [constraints({ excluded: [ip(10, 1, 0, 0, 255, 255, 0, 0)] })], { host: "localhost", names: [ip(10, 1, 2, 3)] }, violated],
    ["an address when only domains and another subnet are permitted", [constraints({ permitted: [dns("localhost"), ip(10, 1, 0, 0, 255, 255, 0, 0)] })], { host: "localhost", names: [ip(10, 2, 0, 1)] }, violated],
    ["a subject outside the permitted directory", [constraints({ permitted: [directory(attribute(ORGANIZATION, "Example"))] })], { host: "localhost", subjectParts: [attribute(ORGANIZATION, "Other")] }, violated],
    ["a constraint with a maximum distance", [extension("551d1e", der(0x30, der(0xa0, der(0x30, dns("localhost"), der(0x81, Buffer.from([1]))))))], { host: "localhost" }, unusable],
    ["an empty list of constraints", [extension("551d1e", der(0x30, der(0xa0)))], { host: "localhost" }, unusable],
    ["a constraint on a form that it cannot compare", [constraints({ excluded: [der(0x88, Buffer.from([42]))] })], { host: "localhost", names: [der(0x88, Buffer.from([42]))] }, unusable],
    ["an unknown critical extension", [extension("2b06010401848d1f02", der(0x05))], { host: "localhost" }, unusable],
  ];
  for (const [name, limits, leafOptions, reason] of refused) {
    it(`refuse ${name}`, () => {
      assert.throws(() => send(limits, leafOptions), { name: "TLSError", alertCode: 42, message: `Certificate chain verification failed: ${reason}` });
    });
  }

  it("refuse an excluded host that a wildcard covers", () => {
    const ca = createCertificate("Wildcard CA", { ca: true, issuer: root, extensions: [constraints({ excluded: [dns("a.example.test")] })] });
    const wildcard = createCertificate("Wildcard", { host: "*.example.test", issuer: ca });
    const open = (hostname: string) => {
      const server = new Server();
      server.flight.policy.hostname = hostname;
      server.send(certificate(wildcard, ca));
    };
    open("b.example.test");
    assert.throws(() => open("a.example.test"), { name: "TLSError", alertCode: 42, message: `Certificate chain verification failed: ${violated}` });
  });

  it("accept a leaf that is inside every constraint", () => {
    const outer = constraints({ permitted: [dns("localhost"), dns("example.test"), ip(10, 0, 0, 0, 255, 0, 0, 0), directory(attribute(ORGANIZATION, "Example  Group"))], excluded: [dns("secret.example.test"), ip(...Array<number>(32).fill(0))] });
    const inner = constraints({ permitted: [dns("localhost"), dns("www.example.test")] });
    const issuerParts = [attribute(ORGANIZATION, "EXAMPLE group", 0x13)];
    const first = createCertificate("CA 0", { ca: true, issuer: root, extensions: [outer] });
    const second = createCertificate("CA 1", { ca: true, issuer: first, extensions: [inner], subjectParts: issuerParts });
    const valid = createCertificate("localhost", { host: "localhost", names: [dns("WWW.example.test"), dns("*.www.example.test"), ip(10, 9, 8, 7)], issuer: second, subjectParts: issuerParts });
    new Server().send(certificate(valid, second, first));
  });
});

describe("stealth server identity", () => {
  const open = (hostname: string, options: Parameters<typeof createCertificate>[1]) => {
    const server = new Server();
    server.flight.policy.hostname = hostname;
    server.send(certificate(createCertificate("localhost", { issuer: root, ...options })));
  };
  const mismatch = (hostname: string) => ({ name: "TLSError", alertCode: 42, message: `Certificate hostname mismatch: expected ${hostname}` });

  it("does not come from the common name", () => {
    assert.throws(() => open("localhost", {}), mismatch("localhost"));
  });

  it("of an address needs an address in the certificate", () => {
    const names = [der(0x87, Buffer.from([127, 0, 0, 1])), der(0x87, Buffer.from([...Array<number>(15).fill(0), 1]))];
    open("127.0.0.1", { names });
    open("[::1]", { names });
    assert.throws(() => open("127.0.0.2", { names }), mismatch("127.0.0.2"));
    assert.throws(() => open("127.0.0.1", { host: "127.0.0.1" }), mismatch("127.0.0.1"));
  });
});

describe("stealth certificate path", () => {
  const expired = "210101000000Z";
  const expiredCa = createCertificate("Expired CA", { ca: true, issuer: root, notAfter: expired });
  const expiredRoot = createCertificate("Expired Root", { ca: true, notAfter: expired });
  const plain = createCertificate("Not a CA", { host: "localhost", issuer: root });
  const signedBy = (issuer: TestCertificate) => createCertificate("localhost", { host: "localhost", issuer });

  const cases: Array<[string, TestCertificate[], TestCertificate[], { alertCode: number; message: string }]> = [
    ["an expired leaf", [createCertificate("localhost", { host: "localhost", issuer: root, notAfter: expired })], [root], { alertCode: 45, message: "Certificate has expired or is not yet valid" }],
    ["an expired intermediate", [signedBy(expiredCa), expiredCa], [root], { alertCode: 45, message: "Intermediate certificate has expired or is not yet valid" }],
    ["an expired trusted root", [signedBy(expiredRoot)], [expiredRoot], { alertCode: 48, message: "Certificate chain does not terminate at a trusted root CA" }],
    ["an issuer that is not a CA", [signedBy(plain), plain], [root], { alertCode: 42, message: "Certificate chain verification failed: issuer is not a CA" }],
    ["an issuer with another name", [leaf, otherRoot], [root], { alertCode: 48, message: "Certificate chain verification failed: issuer mismatch" }],
    ["a missing intermediate", [leaf], [root], { alertCode: 48, message: "Certificate chain does not terminate at a trusted root CA" }],
    ["a self-signed root that is not trusted", [leaf, intermediate, root], [otherRoot], { alertCode: 48, message: "Certificate chain does not terminate at a trusted root CA" }],
    ["more than ten certificates", [leaf, ...Array<TestCertificate>(10).fill(intermediate)], [root], { alertCode: 42, message: "Certificate chain too deep (11 > 10)" }],
  ];
  for (const [name, chain, roots, error] of cases) {
    it(`refuses ${name}`, () => {
      assert.throws(() => new Server({ roots }).send(certificate(...chain)), { name: "TLSError", ...error });
    });
  }
});

describe("stealth compressed certificate", () => {
  const valid = certificateBody(leaf, intermediate);

  it("is accepted when the chain, pin, proof and Finished are valid", () => {
    const server = new Server({ pin: pinOf(leaf) });
    server.send(compressed(valid));
    server.verify(leaf.keys.privateKey);
    server.finish();
    assert.equal(server.flight.finished, true);
  });

  const cases: Array<[string, { profile?: string; insecure?: boolean; pin?: string }, Buffer, { alertCode?: number; message: string | RegExp }]> = [
    ["a self-signed certificate", {}, compressed(certificateBody(selfSigned)), { alertCode: 48, message: "Certificate chain does not terminate at a trusted root CA" }],
    ["a certificate for another host", {}, compressed(certificateBody(otherHost)), { alertCode: 42, message: "Certificate hostname mismatch: expected localhost" }],
    ["a certificate that does not match the pin", { pin: WRONG_PIN }, compressed(valid), { message: /^Certificate public key pin mismatch/ }],
    ["a certificate that does not match the pin, with insecure", { insecure: true, pin: WRONG_PIN }, compressed(valid), { message: /^Certificate public key pin mismatch/ }],
    ["an empty certificate list", { insecure: true, pin: pinOf(leaf) }, compressed(certificateBody()), { alertCode: 50, message: "Server sent empty certificate chain" }],
    ["a message without an offer from Firefox", { profile: "firefox138" }, compressed(valid), { alertCode: 10, message: "Server sent a compressed certificate without an offer" }],
    ["an algorithm that was not offered", {}, compressed(valid, { algorithm: 1, data: deflateSync(valid) }), { alertCode: 47, message: "Unsupported certificate compression algorithm: 1" }],
    ["data that does not decompress", {}, compressed(valid, { data: Buffer.alloc(64, 0xff) }), { alertCode: 42, message: "Certificate decompression failed" }],
    ["a declared length that is too small", {}, compressed(valid, { length: valid.length - 1 }), { alertCode: 42, message: "Certificate decompression failed" }],
    ["a declared length that is too large", {}, compressed(valid, { length: valid.length + 1 }), { alertCode: 42, message: `Decompressed certificate has ${valid.length} bytes, expected ${valid.length + 1}` }],
    ["a declared length of zero", {}, compressed(valid, { length: 0 }), { alertCode: 42, message: "Compressed certificate declares a length of zero" }],
    ["a vector that is longer than the message", {}, message(25, uint(2, 2), uint(valid.length, 3), uint(500, 3), Buffer.alloc(10)), { alertCode: 50, message: "Malformed CompressedCertificate message" }],
    ["data after the vector", {}, message(25, uint(2, 2), uint(valid.length, 3), vector(3, brotliCompressSync(valid)), Buffer.alloc(1)), { alertCode: 50, message: "Malformed CompressedCertificate message" }],
  ];
  for (const [name, options, handshakeMessage, error] of cases) {
    it(`refuses ${name}`, () => {
      assert.throws(() => new Server(options).send(handshakeMessage), { name: "TLSError", ...error });
    });
  }
});
