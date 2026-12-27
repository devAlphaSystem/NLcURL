import { randomBytes, createECDH, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync } from "node:crypto";
import { isIP } from "node:net";
import { TLSError } from "../../core/errors.js";
import { BufferReader } from "../../utils/buffer-reader.js";
import { BufferWriter } from "../../utils/buffer-writer.js";
import { bareHost } from "../../utils/url.js";
import { AlertDescription, RecordType, HandshakeType, ExtensionType, GREASE_VALUES, NamedGroup, ProtocolVersion } from "../constants.js";
import { sniData, supportedVersionsData } from "../../fingerprints/extensions.js";
import type { BrowserProfile, TLSExtensionDef } from "../../fingerprints/types.js";
import { ECH_TAG_LENGTH, ECHSender, type ECHEncryptionParams } from "../ech.js";
import { writeRecord } from "./record-layer.js";

function randomGrease(): number {
  return GREASE_VALUES[Math.floor(Math.random() * GREASE_VALUES.length)]!;
}

/** Draw the last GREASE extension type. As in BoringSSL, it must differ from the first one. */
function randomLastGrease(first: number): number {
  const value = randomGrease();
  return value === first ? value ^ 0x1010 : value;
}

/** Node names of the NIST curves, and the size of an uncompressed point. */
const NIST_CURVES: ReadonlyMap<number, { name: string; pointLength: number }> = new Map([
  [NamedGroup.SECP256R1, { name: "prime256v1", pointLength: 65 }],
  [NamedGroup.SECP384R1, { name: "secp384r1", pointLength: 97 }],
  [NamedGroup.SECP521R1, { name: "secp521r1", pointLength: 133 }],
]);

const X25519_PKCS8_HEADER = Buffer.from("302e020100300506032b656e04220420", "hex");
const X25519_SPKI_HEADER = Buffer.from("302a300506032b656e032100", "hex");

/** Key exchange entry containing the group identifier and key material. */
export interface KeyShareEntry {
  /** Named group identifier. */
  group: number;
  /** Public key bytes. */
  publicKey: Buffer;
  /** Private key bytes. */
  privateKey: Buffer;
}

/**
 * Generate a key pair for the specified TLS named group.
 *
 * @param {number} group - Named group identifier (e.g. X25519, SECP256R1).
 * @returns {KeyShareEntry} Key share entry with public and private key material.
 */
export function generateKeyShare(group: number): KeyShareEntry | null {
  if (group === NamedGroup.X25519) {
    const kp = generateKeyPairSync("x25519");
    const pub = kp.publicKey.export({ type: "spki", format: "der" });
    const priv = kp.privateKey.export({ type: "pkcs8", format: "der" });
    const publicKey = Buffer.from(pub.subarray(pub.length - 32));
    const privateKey = Buffer.from(priv.subarray(priv.length - 32));
    return { group, publicKey, privateKey };
  }

  const curve = NIST_CURVES.get(group);
  if (!curve) return null;
  const ecdh = createECDH(curve.name);
  ecdh.generateKeys();
  return {
    group,
    publicKey: Buffer.from(ecdh.getPublicKey()),
    privateKey: Buffer.from(ecdh.getPrivateKey()),
  };
}

/**
 * Compute the ECDHE secret for the key that the server sent.
 *
 * @param {KeyShareEntry} share - Key pair of the client.
 * @param {Buffer} serverPublicKey - Public key of the server: 32 raw bytes for X25519, an uncompressed point for a NIST curve.
 * @returns {Buffer} Shared secret.
 * @throws {TLSError} If the server key is not valid for the group.
 */
export function computeSharedSecret(share: KeyShareEntry, serverPublicKey: Buffer): Buffer {
  const curve = NIST_CURVES.get(share.group);
  const isValid = curve ? serverPublicKey.length === curve.pointLength && serverPublicKey[0] === 4 : serverPublicKey.length === 32;
  if (!isValid) throw new TLSError("Invalid server key share", AlertDescription.ILLEGAL_PARAMETER);

  let secret: Buffer;
  try {
    if (curve) {
      const ecdh = createECDH(curve.name);
      ecdh.setPrivateKey(share.privateKey);
      secret = ecdh.computeSecret(serverPublicKey);
    } else {
      secret = diffieHellman({
        privateKey: createPrivateKey({ key: Buffer.concat([X25519_PKCS8_HEADER, share.privateKey]), format: "der", type: "pkcs8" }),
        publicKey: createPublicKey({ key: Buffer.concat([X25519_SPKI_HEADER, serverPublicKey]), format: "der", type: "spki" }),
      });
    }
  } catch (err) {
    throw new TLSError("Invalid server key share", AlertDescription.ILLEGAL_PARAMETER, err as Error);
  }
  if (secret.every((byte) => byte === 0)) throw new TLSError("Invalid server key share", AlertDescription.ILLEGAL_PARAMETER);
  return secret;
}

function buildKeyShareExtensionData(keyShares: KeyShareEntry[]): Buffer {
  const w = new BufferWriter(256);
  const lenReserve = w.reserve(2);
  const startPos = w.position;

  for (const ks of keyShares) {
    w.writeUInt16(ks.group);
    w.writeUInt16(ks.publicKey.length);
    w.writeBytes(ks.publicKey);
  }

  w.patchUInt16(lenReserve, w.position - startPos);
  return w.toBuffer();
}

/** Result of building a TLS ClientHello message. */
export interface ClientHelloResult {
  /** Complete TLS record containing the ClientHello. */
  record: Buffer;
  /** Generated key share entries. */
  keyShares: KeyShareEntry[];
  /** Client random bytes. */
  clientRandom: Buffer;
  /** Session ID bytes (may be empty). */
  sessionId: Buffer;
  /** Raw handshake message (without record layer). */
  handshakeMessage: Buffer;
}

/**
 * Build a TLS ClientHello record matching a browser fingerprint profile.
 *
 * @param {BrowserProfile} profile - Browser profile with TLS extension ordering and cipher suites.
 * @param {string} hostname - Server hostname for SNI. An IP address is not sent (RFC 6066 section 3).
 * @returns {ClientHelloResult} ClientHello result with record bytes and key material.
 */
export function buildClientHello(profile: BrowserProfile, hostname: string): ClientHelloResult {
  const tlsProfile = profile.tls;

  const clientRandom = randomBytes(32);
  const sessionId = tlsProfile.randomSessionId ? randomBytes(32) : Buffer.alloc(0);
  const keyShares = tlsProfile.keyShareGroups.map(generateKeyShare).filter((ks): ks is KeyShareEntry => ks !== null);

  const greaseCipher = tlsProfile.grease ? randomGrease() : 0;
  const greaseExt = tlsProfile.grease ? randomGrease() : 0;
  const greaseGroup = tlsProfile.grease ? randomGrease() : 0;
  const greaseVersion = tlsProfile.grease ? randomGrease() : 0;

  const body = new BufferWriter(4096);

  body.writeUInt16(tlsProfile.clientVersion);

  body.writeBytes(clientRandom);

  body.writeUInt8(sessionId.length);
  if (sessionId.length > 0) body.writeBytes(sessionId);

  const ciphers = tlsProfile.grease ? [greaseCipher, ...tlsProfile.cipherSuites] : [...tlsProfile.cipherSuites];
  body.writeUInt16(ciphers.length * 2);
  for (const c of ciphers) body.writeUInt16(c);

  body.writeUInt8(tlsProfile.compressionMethods.length);
  for (const m of tlsProfile.compressionMethods) body.writeUInt8(m);

  const extWriter = new BufferWriter(4096);

  if (tlsProfile.grease) {
    extWriter.writeUInt16(greaseExt);
    extWriter.writeUInt16(1);
    extWriter.writeUInt8(0);
  }

  const isAddress = isIP(bareHost(hostname)) !== 0;
  let paddingPosition = -1;
  for (const extDef of tlsProfile.extensions) {
    if (isAddress && extDef.type === ExtensionType.SERVER_NAME) continue;
    if (extDef.type === ExtensionType.PADDING) {
      paddingPosition = extWriter.position;
      extWriter.writeUInt16(ExtensionType.PADDING);
      extWriter.writeUInt16(0);
      continue;
    }
    writeExtension(extWriter, extDef, hostname, keyShares, tlsProfile, {
      greaseGroup,
      greaseVersion,
    });
  }

  if (tlsProfile.grease) {
    const lastGrease = randomLastGrease(greaseExt);
    extWriter.writeUInt16(lastGrease);
    extWriter.writeUInt16(1);
    extWriter.writeUInt8(0);
  }

  let extBytes = extWriter.toBuffer();

  if (paddingPosition >= 0) {
    const bodyLenWithoutExt = body.position;
    const hsLen = 4 + bodyLenWithoutExt + 2 + extBytes.length;
    if (hsLen >= 256 && hsLen < 512) {
      const paddingNeeded = 512 - hsLen;
      if (paddingNeeded > 0) {
        const before = extBytes.subarray(0, paddingPosition + 2);
        const after = extBytes.subarray(paddingPosition + 4);
        const paddingLenBuf = Buffer.alloc(2);
        paddingLenBuf.writeUInt16BE(paddingNeeded);
        const paddingData = Buffer.alloc(paddingNeeded);
        extBytes = Buffer.concat([before, paddingLenBuf, paddingData, after]);
      }
    }
  }

  body.writeUInt16(extBytes.length);
  body.writeBytes(extBytes);

  const clientHelloBody = body.toBuffer();

  const handshake = new BufferWriter(4 + clientHelloBody.length);
  handshake.writeUInt8(HandshakeType.CLIENT_HELLO);
  handshake.writeUInt24(clientHelloBody.length);
  handshake.writeBytes(clientHelloBody);
  const handshakeMessage = handshake.toBuffer();

  const record = new BufferWriter(5 + handshakeMessage.length);
  record.writeUInt8(RecordType.HANDSHAKE);
  record.writeUInt16(tlsProfile.recordVersion);
  record.writeUInt16(handshakeMessage.length);
  record.writeBytes(handshakeMessage);

  return {
    record: record.toBuffer(),
    keyShares,
    clientRandom,
    sessionId,
    handshakeMessage,
  };
}

function writeExtension(w: BufferWriter, extDef: TLSExtensionDef, hostname: string, keyShares: KeyShareEntry[], tlsProfile: import("../../fingerprints/types.js").TLSProfile, grease: { greaseGroup: number; greaseVersion: number }): void {
  if (extDef.type === ExtensionType.KEY_SHARE) {
    const data = buildKeyShareExtensionData(keyShares);
    w.writeUInt16(ExtensionType.KEY_SHARE);
    w.writeUInt16(data.length);
    w.writeBytes(data);
    return;
  }

  if (extDef.type === ExtensionType.SUPPORTED_GROUPS && tlsProfile.grease) {
    const groups = [grease.greaseGroup, ...tlsProfile.supportedGroups];
    const inner = new BufferWriter(2 + groups.length * 2);
    inner.writeUInt16(groups.length * 2);
    for (const g of groups) inner.writeUInt16(g);
    const data = inner.toBuffer();
    w.writeUInt16(ExtensionType.SUPPORTED_GROUPS);
    w.writeUInt16(data.length);
    w.writeBytes(data);
    return;
  }

  if (extDef.type === ExtensionType.SUPPORTED_VERSIONS && tlsProfile.grease) {
    const versions = [grease.greaseVersion, ...tlsProfile.supportedVersions];
    const inner = new BufferWriter(1 + versions.length * 2);
    inner.writeUInt8(versions.length * 2);
    for (const v of versions) inner.writeUInt16(v);
    const data = inner.toBuffer();
    w.writeUInt16(ExtensionType.SUPPORTED_VERSIONS);
    w.writeUInt16(data.length);
    w.writeBytes(data);
    return;
  }

  w.writeUInt16(extDef.type);
  if (extDef.data) {
    const data = extDef.data(hostname);
    w.writeUInt16(data.length);
    if (data.length > 0) w.writeBytes(data);
  } else {
    w.writeUInt16(0);
  }
}

/** One extension of a serialized ClientHello. */
interface HelloExtension {
  type: number;
  data: Buffer;
}

/** Fields of a serialized ClientHello. */
interface HelloFields {
  /** Protocol version field and random. */
  start: Buffer;
  sessionId: Buffer;
  cipherSuites: Buffer;
  compressionMethods: Buffer;
  extensions: HelloExtension[];
}

function readHello(message: Buffer): HelloFields {
  const reader = new BufferReader(message, 4);
  const fields = { start: reader.readBytes(34), sessionId: reader.readVector8(), cipherSuites: reader.readVector16(), compressionMethods: reader.readVector8() };
  const list = new BufferReader(reader.readVector16());
  const extensions: HelloExtension[] = [];
  while (list.remaining > 0) extensions.push({ type: list.readUInt16(), data: list.readVector16() });
  return { ...fields, extensions };
}

/** Serialize a ClientHello with its handshake header. */
function writeHello({ start, sessionId, cipherSuites, compressionMethods, extensions }: HelloFields): Buffer {
  const extensionsLength = extensions.reduce((sum, { data }) => sum + 4 + data.length, 0);
  if (extensionsLength > 0xffff) throw new TLSError("Invalid HelloRetryRequest selection", AlertDescription.ILLEGAL_PARAMETER);

  const w = new BufferWriter(1024);
  w.writeUInt8(HandshakeType.CLIENT_HELLO);
  w.writeUInt24(start.length + 1 + sessionId.length + 2 + cipherSuites.length + 1 + compressionMethods.length + 2 + extensionsLength);
  w.writeBytes(start);
  w.writeUInt8(sessionId.length);
  w.writeBytes(sessionId);
  w.writeUInt16(cipherSuites.length);
  w.writeBytes(cipherSuites);
  w.writeUInt8(compressionMethods.length);
  w.writeBytes(compressionMethods);
  w.writeUInt16(extensionsLength);
  for (const { type, data } of extensions) {
    w.writeUInt16(type);
    w.writeUInt16(data.length);
    w.writeBytes(data);
  }
  return w.toBuffer();
}

function readUInt16List(list: Buffer): number[] {
  return Array.from({ length: list.length >> 1 }, (_, i) => list.readUInt16BE(i * 2));
}

/** Extensions whose list of 16-bit values has a length of one byte. The others use two bytes. */
const SHORT_LISTS: ReadonlySet<number> = new Set([ExtensionType.SUPPORTED_VERSIONS, ExtensionType.COMPRESS_CERTIFICATE]);

/**
 * Read the 16-bit values that a serialized ClientHello offers in an extension.
 *
 * @param {Buffer} clientHello - ClientHello handshake message.
 * @param {number} type - Extension type.
 * @returns {number[]} Offered values, or an empty list without the extension.
 */
export function readOfferedValues(clientHello: Buffer, type: number): number[] {
  const data = readHello(clientHello).extensions.find((extension) => extension.type === type)?.data;
  if (!data) return [];
  const reader = new BufferReader(data);
  return readUInt16List(SHORT_LISTS.has(type) ? reader.readVector8() : reader.readVector16());
}

/** Choices of a serialized ClientHello that limit the answer of the server. */
export interface ClientOffer {
  sessionId: Buffer;
  cipherSuites: number[];
  extensionTypes: number[];
  /** Protocol versions from supported_versions, or the version field without this extension. */
  versions: number[];
}

/**
 * Read what a serialized ClientHello offers.
 *
 * @param {Buffer} clientHello - ClientHello handshake message.
 * @returns {ClientOffer} Offered values.
 */
export function readClientOffer(clientHello: Buffer): ClientOffer {
  const { start, sessionId, cipherSuites, extensions } = readHello(clientHello);
  const versions = readOfferedValues(clientHello, ExtensionType.SUPPORTED_VERSIONS);
  return { sessionId, cipherSuites: readUInt16List(cipherSuites), extensionTypes: extensions.map(({ type }) => type), versions: versions.length > 0 ? versions : [start.readUInt16BE(0)] };
}

/** Return the extensions with one more: after the last extension of the given type, or else before the final GREASE or pre_shared_key. */
function insertExtension(extensions: HelloExtension[], extension: HelloExtension, after?: number): HelloExtension[] {
  const previous = extensions.findIndex(({ type }) => type === after);
  const last = extensions.at(-1)?.type;
  const isTail = last !== undefined && (GREASE_VALUES.includes(last) || last === ExtensionType.PRE_SHARED_KEY);
  const at = previous >= 0 ? previous + 1 : extensions.length - (isTail ? 1 : 0);
  return [...extensions.slice(0, at), extension, ...extensions.slice(at)];
}

/** ClientHello with or without an encrypted inner message. */
export type ClientHello = ClientHelloResult | ClientHelloECHResult;

/** Check whether a ClientHello has an encrypted inner message. */
export function hasInnerHello(hello: ClientHello): hello is ClientHelloECHResult {
  return "sender" in hello;
}

/** Extended ClientHello result with Encrypted Client Hello inner message. */
export interface ClientHelloECHResult extends ClientHelloResult {
  /** Inner ClientHello handshake message, as the server restores it. */
  innerHandshakeMessage: Buffer;
  /** Client random used in the inner ClientHello. */
  innerRandom: Buffer;
  /** Encryption state. A second ClientHello must use the same one. */
  sender: ECHSender;
}

/**
 * Build a TLS ClientHello with Encrypted Client Hello (ECH) wrapping.
 *
 * Both hellos come from one normal ClientHello, so they share the session ID, key shares, cipher suites and GREASE values.
 *
 * @param {BrowserProfile} profile - Browser fingerprint profile.
 * @param {string} hostname - True server hostname (encrypted in the inner ClientHello).
 * @param {ECHEncryptionParams} echParams - Selected ECH configuration.
 * @returns {ClientHelloECHResult} Extended result with both outer and inner handshake data.
 */
export function buildClientHelloWithECH(profile: BrowserProfile, hostname: string, echParams: ECHEncryptionParams): ClientHelloECHResult {
  const hello = buildClientHello(profile, hostname);
  const base = readHello(hello.handshakeMessage);
  let extensions = base.extensions.map((extension) => (extension.type === ExtensionType.PADDING ? { ...extension, data: Buffer.alloc(0) } : extension));
  if (!extensions.some(({ type }) => type === ExtensionType.ENCRYPTED_CLIENT_HELLO)) {
    extensions = insertExtension(extensions, { type: ExtensionType.ENCRYPTED_CLIENT_HELLO, data: Buffer.alloc(0) });
  }
  const replace = (values: Map<number, Buffer>) => extensions.map(({ type, data }) => ({ type, data: values.get(type) ?? data }));

  const innerRandom = randomBytes(32);
  const inner: HelloFields = {
    ...base,
    start: Buffer.concat([base.start.subarray(0, 2), innerRandom]),
    extensions: replace(
      new Map([
        [ExtensionType.SUPPORTED_VERSIONS, supportedVersionsData([ProtocolVersion.TLS_1_3])],
        [ExtensionType.ENCRYPTED_CLIENT_HELLO, Buffer.from([1])],
      ]),
    ).filter(({ type }) => type !== ExtensionType.SESSION_TICKET),
  };
  const publicName = { type: ExtensionType.SERVER_NAME, data: sniData(echParams.publicName) };
  const hasName = extensions.some(({ type }) => type === ExtensionType.SERVER_NAME);
  const outer: HelloFields = { ...base, extensions: hasName ? replace(new Map([[publicName.type, publicName.data]])) : insertExtension(extensions, publicName) };

  const sender = new ECHSender(echParams);
  const handshakeMessage = sealOuterHello(outer, inner, sender, sender.enc);
  return {
    ...hello,
    record: writeRecord(RecordType.HANDSHAKE, profile.tls.recordVersion, handshakeMessage),
    handshakeMessage,
    innerHandshakeMessage: writeHello(inner),
    innerRandom,
    sender,
  };
}

/** Encode the inner ClientHello for encryption: no session ID, and padding that hides the name length (RFC 9849 sections 5.1 and 6.1.3). */
function encodeInnerHello(inner: HelloFields, maximumNameLength: number): Buffer {
  const encoded = writeHello({ ...inner, sessionId: Buffer.alloc(0) }).subarray(4);
  const serverName = inner.extensions.find(({ type }) => type === ExtensionType.SERVER_NAME)?.data;
  const minimumLength = encoded.length + (serverName ? Math.max(0, maximumNameLength - (serverName.length - 5)) : maximumNameLength + 9);
  return Buffer.concat([encoded, Buffer.alloc(Math.ceil(minimumLength / 32) * 32 - encoded.length)]);
}

/** Serialize the outer ClientHello once, then put the encrypted inner ClientHello in place of the zeros (RFC 9849 section 5.2). */
function sealOuterHello(outer: HelloFields, inner: HelloFields, sender: ECHSender, enc: Buffer): Buffer {
  const { kdfId, aeadId, configId, maximumNameLength } = sender.params;
  const plaintext = encodeInnerHello(inner, maximumNameLength);
  const payloadLength = plaintext.length + ECH_TAG_LENGTH;

  const w = new BufferWriter(10 + enc.length + payloadLength);
  w.writeUInt8(0);
  w.writeUInt16(kdfId);
  w.writeUInt16(aeadId);
  w.writeUInt8(configId);
  w.writeUInt16(enc.length);
  w.writeBytes(enc);
  w.writeUInt16(payloadLength);
  w.writeBytes(Buffer.alloc(payloadLength));

  const index = outer.extensions.findIndex(({ type }) => type === ExtensionType.ENCRYPTED_CLIENT_HELLO);
  const extensions = [...outer.extensions];
  extensions[index] = { type: ExtensionType.ENCRYPTED_CLIENT_HELLO, data: w.toBuffer() };
  const message = writeHello({ ...outer, extensions });
  const payloadEnd = message.length - extensions.slice(index + 1).reduce((sum, { data }) => sum + 4 + data.length, 0);
  sender.seal(message.subarray(4), plaintext).copy(message, payloadEnd - payloadLength);
  return message;
}

/** Changes that a HelloRetryRequest asks for. */
export interface HelloRetry {
  /** Group for a new key share. */
  group?: number;
  /** Complete data of the cookie extension. */
  cookie?: Buffer;
}

/** Most bytes of plaintext that one TLS record can carry (RFC 8446 section 5.1). */
const MAX_RECORD_PLAINTEXT = 16384;

/**
 * Build the second ClientHello after a HelloRetryRequest (RFC 8446 section 4.1.2).
 *
 * Everything that the server did not ask to change stays the same. With ECH the change applies to both hellos,
 * and the inner one is encrypted again with the same key and an empty encapsulated key (RFC 9849 section 6.1.5).
 *
 * @param {ClientHello} first - First ClientHello.
 * @param {HelloRetry} retry - Changes that the server asked for.
 * @returns {ClientHello} Second ClientHello. The `record` can hold more than one record.
 */
export function buildRetryClientHello(first: ClientHello, { group, cookie }: HelloRetry): ClientHello {
  const share = group === undefined ? null : generateKeyShare(group);
  const keyShares = share ? [share] : first.keyShares;
  const update = (message: Buffer): HelloFields => {
    const hello = readHello(message);
    let extensions = hello.extensions.filter(({ type }) => type !== ExtensionType.EARLY_DATA);
    if (share) extensions = extensions.map((extension) => (extension.type === ExtensionType.KEY_SHARE ? { ...extension, data: buildKeyShareExtensionData(keyShares) } : extension));
    if (cookie) extensions = insertExtension(extensions, { type: ExtensionType.COOKIE, data: cookie }, ExtensionType.SUPPORTED_VERSIONS);
    return { ...hello, extensions };
  };

  const outer = update(first.handshakeMessage);
  let result: ClientHello;
  if (hasInnerHello(first)) {
    const inner = update(first.innerHandshakeMessage);
    result = { ...first, keyShares, innerHandshakeMessage: writeHello(inner), handshakeMessage: sealOuterHello(outer, inner, first.sender, Buffer.alloc(0)) };
  } else {
    result = { ...first, keyShares, handshakeMessage: writeHello(outer) };
  }

  const records: Buffer[] = [];
  for (let at = 0; at < result.handshakeMessage.length; at += MAX_RECORD_PLAINTEXT) {
    records.push(writeRecord(RecordType.HANDSHAKE, ProtocolVersion.TLS_1_2, result.handshakeMessage.subarray(at, at + MAX_RECORD_PLAINTEXT)));
  }
  return { ...result, record: Buffer.concat(records) };
}
