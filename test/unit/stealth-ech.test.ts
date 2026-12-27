/**
 * Unit tests for Encrypted Client Hello in src/tls/ech.ts and src/tls/stealth.
 * The server side is an independent receiver. It opens the bytes that the client sends and computes its own confirmations.
 */
import { describe, it, type TestContext } from "node:test";
import { strict as assert } from "node:assert";
import { createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes, type CipherGCMTypes, type KeyObject } from "node:crypto";
import { once } from "node:events";
import * as net from "node:net";
import { getProfile } from "../../src/fingerprints/database.js";
import { ECHSender, selectECHConfig } from "../../src/tls/ech.js";
import { performHandshake } from "../../src/tls/stealth/handshake.js";
import { deriveHandshakeKeys } from "../../src/tls/stealth/key-schedule.js";
import { wrapEncryptedRecord } from "../../src/tls/stealth/record-layer.js";

const HOST = "hidden.example.test";
const PUBLIC_NAME = "public.example";
const MAXIMUM_NAME_LENGTH = 100;
const RETRY_RANDOM = Buffer.from("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c", "hex");
const EMPTY = Buffer.alloc(0);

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

const field = (type: number, data: Buffer) => Buffer.concat([uint(type, 2), vector(2, data)]);
const record = (type: number, fragment: Buffer) => Buffer.concat([Buffer.from([type, 3, 3]), vector(2, fragment)]);

const spkiHeader = Buffer.from("302a300506032b656e032100", "hex");
const x25519Public = (raw: Buffer) => createPublicKey({ key: Buffer.concat([spkiHeader, raw]), format: "der", type: "spki" });
const rawPublic = (key: KeyObject) => key.export({ format: "der", type: "spki" }).subarray(-32);

/** Receiver of RFC 9180 in base mode with X25519 and SHA-256. */
class Receiver {
  readonly sharedSecret: Buffer;
  readonly key: Buffer;
  readonly baseNonce: Buffer;

  constructor(
    keys: { privateKey: KeyObject; publicKey: Buffer },
    enc: Buffer,
    info: Buffer,
    private readonly aead: 1 | 3,
  ) {
    const extract = (suite: Buffer, salt: Buffer, label: string, ikm: Buffer) =>
      createHmac("sha256", salt)
        .update(Buffer.concat([Buffer.from("HPKE-v1"), suite, Buffer.from(label), ikm]))
        .digest();
    const expand = (suite: Buffer, prk: Buffer, label: string, context: Buffer, length: number) =>
      createHmac("sha256", prk)
        .update(Buffer.concat([uint(length, 2), Buffer.from("HPKE-v1"), suite, Buffer.from(label), context, Buffer.from([1])]))
        .digest()
        .subarray(0, length);

    const kem = Buffer.from("4b454d0020", "hex");
    const dh = diffieHellman({ privateKey: keys.privateKey, publicKey: x25519Public(enc) });
    this.sharedSecret = expand(kem, extract(kem, EMPTY, "eae_prk", dh), "shared_secret", Buffer.concat([enc, keys.publicKey]), 32);

    const suite = Buffer.concat([Buffer.from("HPKE"), uint(0x20, 2), uint(1, 2), uint(aead, 2)]);
    const context = Buffer.concat([Buffer.from([0]), extract(suite, EMPTY, "psk_id_hash", EMPTY), extract(suite, EMPTY, "info_hash", info)]);
    const secret = extract(suite, this.sharedSecret, "secret", EMPTY);
    this.key = expand(suite, secret, "key", context, aead === 1 ? 16 : 32);
    this.baseNonce = expand(suite, secret, "base_nonce", context, 12);
  }

  open(sequence: number, aad: Buffer, ciphertext: Buffer): Buffer {
    const nonce = Buffer.from(this.baseNonce);
    nonce[11]! ^= sequence;
    const decipher = createDecipheriv((this.aead === 1 ? "aes-128-gcm" : "chacha20-poly1305") as CipherGCMTypes, this.key, nonce, { authTagLength: 16 });
    decipher.setAAD(aad);
    decipher.setAuthTag(ciphertext.subarray(-16));
    return Buffer.concat([decipher.update(ciphertext.subarray(0, -16)), decipher.final()]);
  }
}

describe("independent HPKE receiver", () => {
  it("reproduces RFC 9180 appendix A.1.1", () => {
    const hex = (text: string) => Buffer.from(text, "hex");
    const publicKey = hex("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d");
    const privateKey = createPrivateKey({ key: Buffer.concat([hex("302e020100300506032b656e04220420"), hex("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8")]), format: "der", type: "pkcs8" });
    const receiver = new Receiver({ privateKey, publicKey }, hex("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431"), hex("4f6465206f6e2061204772656369616e2055726e"), 1);
    assert.equal(receiver.sharedSecret.toString("hex"), "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc");
    assert.equal(receiver.key.toString("hex"), "4531685d41d65f03dc48f6b8302c05b0");
    assert.equal(receiver.baseNonce.toString("hex"), "56d890e5accaaf011cff4b7d");
    const plaintext = "4265617574792069732074727574682c20747275746820626561757479";
    const ciphertexts = ["f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a", "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84"];
    for (const [i, ciphertext] of ciphertexts.entries()) assert.equal(receiver.open(i, Buffer.from(`Count-${i}`), hex(ciphertext)).toString("hex"), plaintext);
  });
});

/** Build one ECHConfig with X25519 and SHA-256. */
function echConfig(publicKey: Buffer, { version = 0xfe0d, aeads = [1], name = PUBLIC_NAME, extensions = EMPTY } = {}): Buffer {
  const suites = aeads.map((aead) => Buffer.concat([uint(1, 2), uint(aead, 2)]));
  return Buffer.concat([uint(version, 2), vector(2, Buffer.from([7]), uint(0x20, 2), vector(2, publicKey), vector(2, ...suites), Buffer.from([MAXIMUM_NAME_LENGTH]), vector(1, Buffer.from(name)), vector(2, extensions))]);
}

interface Hello {
  random: Buffer;
  sessionId: Buffer;
  /** Bytes from the cipher suites to the end of the extensions. */
  rest: Buffer;
  extensions: Array<{ type: number; data: Buffer; offset: number }>;
  /** Bytes after the extensions. */
  tail: Buffer;
}

/** Read a ClientHello without its handshake header. */
function readHello(body: Buffer): Hello {
  let at = 34;
  const sessionId = body.subarray(at + 1, at + 1 + body[at]!);
  const start = at + 1 + sessionId.length;
  at = start + 2 + body.readUInt16BE(start);
  at += 1 + body[at]!;
  const end = at + 2 + body.readUInt16BE(at);
  const extensions: Hello["extensions"] = [];
  for (at += 2; at < end; at += 4 + body.readUInt16BE(at + 2)) extensions.push({ type: body.readUInt16BE(at), offset: at + 4, data: body.subarray(at + 4, at + 4 + body.readUInt16BE(at + 2)) });
  return { random: body.subarray(2, 34), sessionId, rest: body.subarray(start, end), extensions, tail: body.subarray(end) };
}

function only(hello: Hello, type: number): Buffer {
  const found = hello.extensions.filter((extension) => extension.type === type);
  assert.equal(found.length, 1, `Extension ${type} must appear once`);
  return found[0]!.data;
}

const serverName = (name: string) => vector(2, Buffer.from([0]), vector(2, Buffer.from(name)));

/** Decrypts the ClientHello messages of one connection and checks their form. */
class EchServer {
  readonly keys = generateKeyPairSync("x25519");
  readonly config: Buffer;
  private readonly publicKey = rawPublic(this.keys.publicKey);
  private receiver: Receiver | null = null;

  constructor(private readonly aead: 1 | 3) {
    this.config = echConfig(this.publicKey, { aeads: [2, aead] });
  }

  /** Open the inner ClientHello, and return it as a complete handshake message. */
  open(wire: Buffer, sequence: number): { inner: Hello; outer: Hello; message: Buffer; enc: Buffer } {
    assert.equal(wire.includes(HOST), false);
    const outer = readHello(wire.subarray(4));
    assert.equal(outer.tail.length, 0);
    assert.deepEqual(only(outer, 0), serverName(PUBLIC_NAME));

    const ech = only(outer, 0xfe0d);
    assert.equal(ech.subarray(0, 6).toString("hex"), `000001000${this.aead}07`);
    const encEnd = 8 + ech.readUInt16BE(6);
    const enc = ech.subarray(8, encEnd);
    const payload = ech.subarray(encEnd + 2);
    assert.equal(ech.readUInt16BE(encEnd), payload.length);
    this.receiver ??= new Receiver({ privateKey: this.keys.privateKey, publicKey: this.publicKey }, enc, Buffer.concat([Buffer.from("tls ech\0"), this.config]), this.aead);

    const aad = Buffer.from(wire.subarray(4));
    const payloadEnd = outer.extensions.find(({ type }) => type === 0xfe0d)!.offset + ech.length;
    aad.fill(0, payloadEnd - payload.length, payloadEnd);
    const plaintext = this.receiver.open(sequence, aad, payload);

    const inner = readHello(plaintext);
    assert.equal(inner.sessionId.length, 0);
    assert.ok(inner.tail.every((byte) => byte === 0));
    const used = plaintext.length - inner.tail.length + MAXIMUM_NAME_LENGTH - HOST.length;
    assert.equal(plaintext.length, used + (31 - ((used - 1) % 32)));

    assert.deepEqual(only(inner, 0), serverName(HOST));
    assert.deepEqual(only(inner, 0xfe0d), Buffer.from([1]));
    assert.deepEqual(only(inner, 0x2b), Buffer.from([2, 3, 4]));
    assert.equal(
      inner.extensions.some(({ type }) => type === 0x23 || type === 0x29),
      false,
    );
    assert.equal(inner.random.equals(outer.random), false);
    return { inner, outer, message: message(1, plaintext.subarray(0, 34), vector(1, outer.sessionId), inner.rest), enc };
  }
}

/** Serve one connection. The callback gets each ClientHello and returns the answer. Resolves with the record types that the client sent. */
async function serve(t: TestContext, answer: (hello: Buffer, index: number) => Buffer): Promise<{ port: number; sent: Promise<number[]> }> {
  const server = net.createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const connected = once(server, "connection") as Promise<[net.Socket]>;
  const sent = (async () => {
    const [peer] = await connected;
    peer.on("error", () => {});
    const types: number[] = [];
    let hellos = 0;
    let received = Buffer.alloc(0);
    let failure: unknown;
    peer.on("data", (chunk: Buffer) => {
      received = Buffer.concat([received, chunk]);
      while (received.length >= 5 && received.length >= 5 + received.readUInt16BE(3)) {
        const end = 5 + received.readUInt16BE(3);
        const fragment = received.subarray(5, end);
        types.push(received[0]!);
        received = received.subarray(end);
        if (types.at(-1) !== 22) continue;
        try {
          peer.write(answer(fragment, hellos++));
        } catch (err) {
          failure = err;
          peer.destroy();
        }
      }
    });
    await once(peer, "close");
    if (failure) throw failure;
    return types;
  })();
  return { port: (server.address() as net.AddressInfo).port, sent };
}

/** Run a handshake with ECH. The entries before the usable one must be skipped. */
async function connect(t: TestContext, port: number, profile: string, configs: Buffer[]): Promise<void> {
  const params = selectECHConfig(vector(2, ...configs));
  assert.ok(params);
  const socket = net.connect(port, "127.0.0.1");
  socket.on("error", () => {});
  t.after(() => socket.destroy());
  await once(socket, "connect");
  try {
    await performHandshake(socket, getProfile(profile)!, HOST, true, undefined, params);
  } finally {
    socket.destroy();
  }
}

/** Compute a confirmation of RFC 9849 section 7.2 from the messages, whose last one has zeros in its place. */
function confirmation(hash: "sha256" | "sha384", label: string, innerRandom: Buffer, ...messages: Buffer[]): Buffer {
  const digest = createHash(hash).update(Buffer.concat(messages)).digest();
  const info = Buffer.concat([uint(8, 2), vector(1, Buffer.from(`tls13 ${label}`)), vector(1, digest)]);
  return Buffer.from(hkdfSync(hash, innerRandom, Buffer.alloc(digest.length), info, 8));
}

/** Build a ServerHello whose random ends with the given bytes. */
function serverHello(random: Buffer, end: Buffer, sessionId: Buffer, suite: number, share: Buffer): Buffer {
  return message(2, Buffer.from([3, 3]), random, end, vector(1, sessionId), uint(suite, 2), Buffer.from([0]), vector(2, field(0x2b, Buffer.from([3, 4])), field(0x33, Buffer.concat([uint(0x1d, 2), vector(2, share)]))));
}

/** Return the X25519 key of a key_share extension. */
function clientShare(hello: Hello): Buffer {
  const list = only(hello, 0x33);
  for (let at = 2; at < list.length; at += 4 + list.readUInt16BE(at + 2)) if (list.readUInt16BE(at) === 0x1d) return list.subarray(at + 4, at + 36);
  return assert.fail("No X25519 share");
}

describe("stealth handshake with ECH", () => {
  it("encrypts with AES-128-GCM, accepts the confirmation and uses the inner hello for the keys", { timeout: 5000 }, async (t) => {
    const ech = new EchServer(1);
    const { port, sent } = await serve(t, (hello) => {
      const { inner, outer, message: innerMessage } = ech.open(hello, 0);
      const keys = generateKeyPairSync("x25519");
      const random = randomBytes(24);
      const build = (end: Buffer) => serverHello(random, end, outer.sessionId, 0x1302, rawPublic(keys.publicKey));
      const reply = build(confirmation("sha384", "ech accept confirmation", inner.random, innerMessage, build(Buffer.alloc(8))));

      const secret = diffieHellman({ privateKey: keys.privateKey, publicKey: x25519Public(clientShare(inner)) });
      const helloHash = createHash("sha384")
        .update(Buffer.concat([innerMessage, reply]))
        .digest();
      const { serverHandshakeKey, serverHandshakeIV } = deriveHandshakeKeys("sha384", secret, helloHash, 32, 12);
      const encryptedExtensions = message(8, vector(2, field(0xfe0d, vector(2, ech.config))));
      return Buffer.concat([record(22, reply), record(20, Buffer.from([1])), wrapEncryptedRecord("aes-256-gcm", serverHandshakeKey, serverHandshakeIV, 0n, 22, encryptedExtensions)]);
    });
    const unusable = [echConfig(randomBytes(32), { version: 0xfe0a }), echConfig(randomBytes(32), { extensions: field(0x8001, EMPTY) }), echConfig(randomBytes(32), { name: "192.0.2.1" }), echConfig(randomBytes(32), { aeads: [2] })];
    await assert.rejects(connect(t, port, "chrome123", [...unusable, ech.config]), { name: "TLSError", alertCode: 110, message: "Unexpected ECH in EncryptedExtensions" });
    assert.deepEqual(await sent, [22]);
  });

  it("encrypts again with ChaCha20-Poly1305 after a retry, and requires a second confirmation", { timeout: 5000 }, async (t) => {
    const ech = new EchServer(3);
    const cookie = vector(2, Buffer.from([9, 0, 9]));
    let first: ReturnType<EchServer["open"]> | undefined;
    const { port, sent } = await serve(t, (hello, index) => {
      if (index === 0) {
        first = ech.open(hello, 0);
        assert.equal(first.enc.length, 32);
        const { inner, outer, message: innerMessage } = first;
        const build = (end: Buffer) => message(2, Buffer.from([3, 3]), RETRY_RANDOM, vector(1, outer.sessionId), Buffer.from([0x13, 0x01, 0]), vector(2, field(0x2b, Buffer.from([3, 4])), field(0x2c, cookie), field(0xfe0d, end)));
        const replaced = message(254, createHash("sha256").update(innerMessage).digest());
        return record(22, build(confirmation("sha256", "hrr ech accept confirmation", inner.random, replaced, build(Buffer.alloc(8)))));
      }
      const second = ech.open(hello, 1);
      assert.equal(second.enc.length, 0);
      assert.deepEqual(only(second.inner, 0x2c), cookie);
      assert.deepEqual(only(second.inner, 0x33), only(first!.inner, 0x33));
      assert.deepEqual([second.inner.random, second.outer.random, second.outer.sessionId], [first!.inner.random, first!.outer.random, first!.outer.sessionId]);
      return record(22, serverHello(randomBytes(24), randomBytes(8), second.outer.sessionId, 0x1301, rawPublic(generateKeyPairSync("x25519").publicKey)));
    });
    await assert.rejects(connect(t, port, "firefox138", [ech.config]), { name: "TLSError", alertCode: 47, message: "ECH acceptance changed after retry" });
    assert.deepEqual(await sent, [22, 20, 22]);
  });

  const share = rawPublic(generateKeyPairSync("x25519").publicKey);
  const rejections: Array<[string, (sessionId: Buffer) => Buffer]> = [
    ["a ServerHello", (sessionId) => serverHello(randomBytes(24), randomBytes(8), sessionId, 0x1301, share)],
    ["a HelloRetryRequest", (sessionId) => message(2, Buffer.from([3, 3]), RETRY_RANDOM, vector(1, sessionId), Buffer.from([0x13, 0x01, 0]), vector(2, field(0x2b, Buffer.from([3, 4])), field(0x33, uint(0x18, 2))))],
    ["a TLS 1.2 ServerHello", (sessionId) => message(2, Buffer.from([3, 3]), randomBytes(32), vector(1, sessionId), Buffer.from([0xc0, 0x2f, 0]))],
  ];
  for (const [name, build] of rejections) {
    it(`stops after ${name} without a confirmation, and sends nothing more`, { timeout: 5000 }, async (t) => {
      const ech = new EchServer(1);
      const { port, sent } = await serve(t, (hello) => record(22, build(ech.open(hello, 0).outer.sessionId)));
      await assert.rejects(connect(t, port, "chrome123", [ech.config]), { name: "TLSError", alertCode: 121, message: "Server rejected ECH" });
      assert.deepEqual(await sent, [22]);
    });
  }
});

describe("stealth handshake with a ServerHello that is too short", () => {
  for (const [name, body] of [
    ["no body", EMPTY],
    ["only a version", Buffer.from([3, 3])],
  ] as const) {
    it(`fails with a decode error for ${name}`, { timeout: 5000 }, async (t) => {
      const { port, sent } = await serve(t, () => record(22, message(2, body)));
      await assert.rejects(connect(t, port, "chrome123", [new EchServer(1).config]), { name: "TLSError", alertCode: 50, message: "Malformed ServerHello message" });
      await sent;
    });
  }
});

describe("selectECHConfig", () => {
  const usable = echConfig(randomBytes(32));

  it("returns null when no entry is supported", () => {
    assert.equal(selectECHConfig(vector(2, echConfig(randomBytes(32), { version: 0xfe0a }))), null);
  });

  it("refuses a malformed list", () => {
    const broken: Array<[string, Buffer]> = [
      ["an empty list", vector(2)],
      ["data after the list", Buffer.concat([vector(2, usable), Buffer.from([0])])],
      ["a cut entry", vector(2, usable.subarray(0, -1))],
      ["an entry without cipher suites", vector(2, echConfig(randomBytes(32), { aeads: [] }))],
      ["an extension that is longer than its list", vector(2, echConfig(randomBytes(32), { extensions: Buffer.from([0, 1, 0, 9]) }))],
    ];
    for (const [name, list] of broken) assert.throws(() => selectECHConfig(list), { name: "TLSError", alertCode: 50, message: "Malformed ECH configuration list" }, name);
  });

  it("gives a public key without a usable secret to the sender, which refuses it", () => {
    const params = selectECHConfig(vector(2, echConfig(Buffer.alloc(32))));
    assert.ok(params);
    assert.throws(() => new ECHSender(params), { name: "TLSError", alertCode: 47, message: "Invalid public key in the ECH configuration" });
  });
});
