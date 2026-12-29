import { randomBytes, createHmac, createCipheriv, generateKeyPairSync, diffieHellman, createPublicKey, type CipherGCMTypes } from "node:crypto";
import { TLSError } from "../core/errors.js";
import { BufferReader } from "../utils/buffer-reader.js";
import { AlertDescription, ExtensionType } from "./constants.js";

/** Parsed individual Encrypted Client Hello configuration entry. */
export interface ECHConfig {
  /** ECH config version identifier. */
  version: number;
  /** Length of the configuration contents. */
  length: number;
  /** Raw configuration content bytes. */
  contents: Buffer;
  /** Public name (outer SNI) extracted from the config. */
  publicName: string;
}

/** Complete parsed ECH configuration list with outer SNI. */
export interface ECHParameters {
  /** Raw serialized ECHConfigList buffer. */
  echConfigList: Buffer;
  /** Outer SNI derived from the first config's public name. */
  outerSNI: string;
  /** Individual ECH configuration entries. */
  configs: ECHConfig[];
}

/** User-facing options for Encrypted Client Hello. */
export interface ECHOptions {
  /** Whether to use ECH. The default uses it with stealth TLS when a configuration is known. `true` is refused without stealth TLS, and `false` ignores the other options. */
  enabled?: boolean;
  /** Base64 or binary ECHConfigList. It is refused without stealth TLS. */
  echConfigList?: string | Buffer;
  /** Not supported: `true` is refused. A browser profile sends its own GREASE ECH extension without this option. */
  grease?: boolean;
  /** No effect. A connection that the server rejects is not tried again. */
  maxRetries?: number;
}

/**
 * Parse a serialized ECHConfigList into structured parameters.
 * The entries are split, but not validated. The handshake refuses an invalid entry.
 *
 * @param {Buffer} data - Raw ECHConfigList buffer.
 * @returns {ECHParameters|null} Parsed parameters, or `null` if the list is cut off or has no complete entry.
 */
export function parseECHConfigList(data: Buffer): ECHParameters | null {
  if (data.length < 4) return null;

  const totalLength = data.readUInt16BE(0);
  if (totalLength + 2 > data.length) return null;

  const configs: ECHConfig[] = [];
  let offset = 2;

  while (offset + 4 <= 2 + totalLength) {
    const version = data.readUInt16BE(offset);
    offset += 2;
    const configLength = data.readUInt16BE(offset);
    offset += 2;

    if (offset + configLength > 2 + totalLength) break;

    const contents = data.subarray(offset, offset + configLength);

    const publicName = extractPublicName(contents);

    configs.push({
      version,
      length: configLength,
      contents,
      publicName,
    });

    offset += configLength;
  }

  if (configs.length === 0) return null;

  const outerSNI = configs[0]!.publicName;

  return {
    echConfigList: data,
    outerSNI,
    configs,
  };
}

function extractPublicName(contents: Buffer): string {
  if (contents.length < 7) return "";

  let offset = 0;

  offset += 1;
  offset += 2;
  if (offset + 2 > contents.length) return "";
  const pkLen = contents.readUInt16BE(offset);
  offset += 2 + pkLen;

  if (offset + 2 > contents.length) return "";
  const csLen = contents.readUInt16BE(offset);
  offset += 2 + csLen;

  if (offset >= contents.length) return "";
  offset += 1;

  if (offset >= contents.length) return "";
  const nameLen = contents[offset]!;
  offset += 1;

  if (offset + nameLen > contents.length) return "";
  return contents.subarray(offset, offset + nameLen).toString("ascii");
}

/**
 * Generate a GREASE Encrypted Client Hello extension payload.
 *
 * @returns {Buffer} Random GREASE ECH extension data.
 */
export function generateGreaseECH(): Buffer {
  const payloadLen = 128 + Math.floor(Math.random() * 64);
  const buf = Buffer.alloc(1 + 4 + 1 + 2 + 32 + 2 + payloadLen);
  let offset = 0;

  buf[offset++] = 0x00;

  buf.writeUInt16BE(0x0001, offset);
  offset += 2;
  buf.writeUInt16BE(0x0001, offset);
  offset += 2;

  buf[offset++] = randomBytes(1)[0]!;

  const enc = randomBytes(32);
  buf.writeUInt16BE(32, offset);
  offset += 2;
  enc.copy(buf, offset);
  offset += 32;

  const payload = randomBytes(payloadLen);
  buf.writeUInt16BE(payloadLen, offset);
  offset += 2;
  payload.copy(buf, offset);

  return buf;
}

/** The ECHConfig that the client uses for a connection. */
export interface ECHEncryptionParams {
  /** Exact bytes of the entry, with its version and length. */
  configRaw: Buffer;
  configId: number;
  /** X25519 public key of the server. */
  publicKey: Buffer;
  kdfId: number;
  aeadId: number;
  maximumNameLength: number;
  /** Host name for the outer ClientHello. */
  publicName: string;
}

const KEM_X25519_SHA256 = 0x0020;
const KDF_SHA256 = 0x0001;

/** Supported HPKE ciphers by AEAD identifier. */
const AEADS: ReadonlyMap<number, { algorithm: string; keyLength: number }> = new Map([
  [0x0001, { algorithm: "aes-128-gcm", keyLength: 16 }],
  [0x0003, { algorithm: "chacha20-poly1305", keyLength: 32 }],
]);

/** Dot-separated labels of letters, digits and hyphens. A last label like a number would be an IPv4 address. */
const PUBLIC_NAME = /^(?!(?:.*\.)?(?:\d+|0x[0-9a-f]*)$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;

/**
 * Choose the first entry of an ECHConfigList that this client supports (RFC 9849 section 4).
 *
 * @param {Buffer} echConfigList - Serialized ECHConfigList.
 * @returns {ECHEncryptionParams | null} Selected entry, or `null` when the list is valid but has no supported entry.
 * @throws {TLSError} If the list is malformed.
 */
export function selectECHConfig(echConfigList: Buffer): ECHEncryptionParams | null {
  try {
    let selected: ECHEncryptionParams | null = null;
    for (const { version, contents, raw } of readECHConfigList(echConfigList)) {
      if (version === ExtensionType.ENCRYPTED_CLIENT_HELLO) selected ??= readECHConfig(contents, raw);
    }
    return selected;
  } catch (err) {
    if (err instanceof RangeError) throw new TLSError("Malformed ECH configuration list", AlertDescription.DECODE_ERROR, err);
    throw err;
  }
}

/** Split an ECHConfigList into its entries. Throws a RangeError when the framing is invalid. */
export function readECHConfigList(data: Buffer): Array<{ version: number; contents: Buffer; raw: Buffer }> {
  const list = readExactly(data, (reader) => reader.readVector16());
  if (list.length === 0) throw new RangeError("Empty ECHConfigList");
  const reader = new BufferReader(list);
  const entries: Array<{ version: number; contents: Buffer; raw: Buffer }> = [];
  while (reader.remaining > 0) {
    const start = reader.position;
    const version = reader.readUInt16();
    const contents = reader.readVector16();
    entries.push({ version, contents, raw: list.subarray(start, reader.position) });
  }
  return entries;
}

function readExactly<T>(data: Buffer, read: (reader: BufferReader) => T): T {
  const reader = new BufferReader(data);
  const value = read(reader);
  if (reader.remaining > 0) throw new RangeError("Unexpected data after a structure");
  return value;
}

function readECHConfig(contents: Buffer, configRaw: Buffer): ECHEncryptionParams | null {
  const config = readExactly(contents, (reader) => ({
    configId: reader.readUInt8(),
    kemId: reader.readUInt16(),
    publicKey: reader.readVector16(),
    suites: reader.readVector16(),
    maximumNameLength: reader.readUInt8(),
    publicName: reader.readVector8().toString("latin1"),
    extensions: new BufferReader(reader.readVector16()),
  }));
  const { configId, publicKey, suites, maximumNameLength, publicName, extensions } = config;
  if (publicKey.length === 0 || publicName.length === 0) throw new RangeError("Empty field in an ECHConfig");
  if (suites.length === 0 || suites.length % 4 !== 0) throw new RangeError("Invalid cipher suites in an ECHConfig");

  let hasMandatoryExtension = false;
  while (extensions.remaining > 0) {
    if (extensions.readUInt16() >= 0x8000) hasMandatoryExtension = true;
    extensions.readVector16();
  }
  if (hasMandatoryExtension || config.kemId !== KEM_X25519_SHA256 || publicKey.length !== 32 || !PUBLIC_NAME.test(publicName)) return null;

  for (let at = 0; at < suites.length; at += 4) {
    const kdfId = suites.readUInt16BE(at);
    const aeadId = suites.readUInt16BE(at + 2);
    if (kdfId === KDF_SHA256 && AEADS.has(aeadId)) return { configRaw, configId, publicKey, kdfId, aeadId, maximumNameLength, publicName };
  }
  return null;
}

function hpkeHkdfExtract(salt: Buffer, ikm: Buffer): Buffer {
  const s = salt.length === 0 ? Buffer.alloc(32) : salt;
  return Buffer.from(createHmac("sha256", s).update(ikm).digest());
}

function hpkeHkdfExpand(prk: Buffer, info: Buffer, length: number): Buffer {
  const N = Math.ceil(length / 32);
  const okm = Buffer.alloc(N * 32);
  let T = Buffer.alloc(0);
  for (let i = 1; i <= N; i++) {
    const hmac = createHmac("sha256", prk);
    hmac.update(T);
    hmac.update(info);
    hmac.update(Buffer.from([i]));
    T = Buffer.from(hmac.digest());
    T.copy(okm, (i - 1) * 32);
  }
  return okm.subarray(0, length);
}

function labeledExtract(suiteId: Buffer, salt: Buffer, label: string, ikm: Buffer): Buffer {
  const hpkeV1 = Buffer.from("HPKE-v1", "ascii");
  const labelBuf = Buffer.from(label, "ascii");
  const labeledIkm = Buffer.concat([hpkeV1, suiteId, labelBuf, ikm]);
  return hpkeHkdfExtract(salt, labeledIkm);
}

function labeledExpand(suiteId: Buffer, prk: Buffer, label: string, info: Buffer, length: number): Buffer {
  const hpkeV1 = Buffer.from("HPKE-v1", "ascii");
  const labelBuf = Buffer.from(label, "ascii");
  const lenBuf = Buffer.alloc(2);
  lenBuf.writeUInt16BE(length);
  const labeledInfo = Buffer.concat([lenBuf, hpkeV1, suiteId, labelBuf, info]);
  return hpkeHkdfExpand(prk, labeledInfo, length);
}

/** SubjectPublicKeyInfo header of a raw X25519 public key. */
const X25519_SPKI_HEADER = Buffer.from("302a300506032b656e032100", "hex");

/** Create a shared secret for the server key: DHKEM(X25519, HKDF-SHA256), RFC 9180 section 4.1. */
function encapsulate(publicKey: Buffer): { sharedSecret: Buffer; enc: Buffer } {
  const ephemeral = generateKeyPairSync("x25519");
  const enc = Buffer.from(ephemeral.publicKey.export({ type: "spki", format: "der" }).subarray(-32));

  let dh: Buffer;
  try {
    dh = diffieHellman({ privateKey: ephemeral.privateKey, publicKey: createPublicKey({ key: Buffer.concat([X25519_SPKI_HEADER, publicKey]), format: "der", type: "spki" }) });
  } catch (err) {
    throw new TLSError("Invalid public key in the ECH configuration", AlertDescription.ILLEGAL_PARAMETER, err as Error);
  }
  if (dh.every((byte) => byte === 0)) throw new TLSError("Invalid public key in the ECH configuration", AlertDescription.ILLEGAL_PARAMETER);

  const suiteId = Buffer.from("KEM\x00\x20", "latin1");
  const prk = labeledExtract(suiteId, Buffer.alloc(0), "eae_prk", dh);
  return { sharedSecret: labeledExpand(suiteId, prk, "shared_secret", Buffer.concat([enc, publicKey]), 32), enc };
}

/** Bytes that the HPKE ciphers add to the plaintext. */
export const ECH_TAG_LENGTH = 16;

/**
 * HPKE sender for the ClientHello messages of one handshake (RFC 9180 section 5, base mode).
 *
 * The key is fixed when the sender is created. Each call of `seal` uses the next sequence number.
 */
export class ECHSender {
  /** Encapsulated key for the first ClientHello. */
  readonly enc: Buffer;
  /** Configuration that the sender encrypts for. */
  readonly params: ECHEncryptionParams;
  private readonly algorithm: string;
  private readonly key: Buffer;
  private readonly baseNonce: Buffer;
  private sequence = 0;

  constructor(params: ECHEncryptionParams) {
    const { algorithm, keyLength } = AEADS.get(params.aeadId)!;
    const { sharedSecret, enc } = encapsulate(params.publicKey);
    this.params = params;
    this.enc = enc;
    this.algorithm = algorithm;

    const suiteId = Buffer.from("HPKE\0\0\0\0\0\0", "latin1");
    suiteId.writeUInt16BE(KEM_X25519_SHA256, 4);
    suiteId.writeUInt16BE(params.kdfId, 6);
    suiteId.writeUInt16BE(params.aeadId, 8);

    const empty = Buffer.alloc(0);
    const info = Buffer.concat([Buffer.from("tls ech\0", "latin1"), params.configRaw]);
    const context = Buffer.concat([Buffer.from([0]), labeledExtract(suiteId, empty, "psk_id_hash", empty), labeledExtract(suiteId, empty, "info_hash", info)]);
    const secret = labeledExtract(suiteId, sharedSecret, "secret", empty);
    this.key = labeledExpand(suiteId, secret, "key", context, keyLength);
    this.baseNonce = labeledExpand(suiteId, secret, "base_nonce", context, 12);
  }

  /**
   * Encrypt an encoded inner ClientHello.
   *
   * @param {Buffer} aad - Outer ClientHello without the handshake header, with zeros in place of the payload.
   * @param {Buffer} plaintext - Encoded and padded inner ClientHello.
   * @returns {Buffer} Ciphertext followed by the tag.
   */
  seal(aad: Buffer, plaintext: Buffer): Buffer {
    const nonce = Buffer.from(this.baseNonce);
    nonce.writeUInt32BE((nonce.readUInt32BE(8) ^ this.sequence++) >>> 0, 8);
    const cipher = createCipheriv(this.algorithm as CipherGCMTypes, this.key, nonce, { authTagLength: ECH_TAG_LENGTH });
    cipher.setAAD(aad);
    return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  }
}

/**
 * Parse ECH retry configuration from a server's EncryptedExtensions.
 *
 * @param {Buffer} data - Serialized ECHConfigList from the retry_configs extension.
 * @returns {ECHParameters | null} Parsed retry parameters, or `null` as for {@link parseECHConfigList}.
 */
export function parseECHRetryConfigs(data: Buffer): ECHParameters | null {
  return parseECHConfigList(data);
}

/**
 * Determine whether an ECH retry should be attempted.
 *
 * @param {number} retryCount - Number of retries already attempted.
 * @param {number} maxRetries - Maximum allowed retries.
 * @param {ECHParameters | null} retryConfigs - Retry ECH configs from the server.
 * @returns {boolean} `true` if another retry is warranted.
 */
export function shouldRetryECH(retryCount: number, maxRetries: number, retryConfigs: ECHParameters | null): boolean {
  if (retryCount >= maxRetries) return false;
  if (!retryConfigs || retryConfigs.configs.length === 0) return false;
  return true;
}
