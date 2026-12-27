import { createHash, timingSafeEqual, type Hash, type KeyObject } from "node:crypto";
import { rootCertificates } from "node:tls";
import * as net from "node:net";
import { BufferReader } from "../../utils/buffer-reader.js";
import { BufferWriter } from "../../utils/buffer-writer.js";
import { RecordType, HandshakeType, ProtocolVersion, CipherSuite, AlertDescription, ExtensionType } from "../constants.js";
import { TLSError } from "../../core/errors.js";
import type { BrowserProfile } from "../../fingerprints/types.js";
import { buildClientHello, buildClientHelloWithECH, buildRetryClientHello, computeSharedSecret, generateKeyShare, hasInnerHello, readClientOffer, readOfferedValues, type ClientHello, type HelloRetry } from "./client-hello.js";
import { readRecord, writeRecord, wrapEncryptedRecord, unwrapEncryptedRecord, type AEADAlgorithm, type TLSRecord } from "./record-layer.js";
import { type HashAlgorithm, hkdfExtract, hkdfExpandLabel, deriveHandshakeKeys, deriveApplicationKeys, keyIVLengths, computeFinishedVerifyData, deriveSecret, zeroKey } from "./key-schedule.js";
import { performTLS12Handshake, type TLS12HandshakeContext } from "./tls12-handshake.js";
import { authenticateServerCertificate, decodeMessage, decompressCertificate, verifyServerProof, type ServerCertificatePolicy } from "./certificate.js";
import { readECHConfigList, type ECHEncryptionParams } from "../ech.js";

/** Supported cipher suites of TLS 1.3. */
const TLS13_SUITES: ReadonlyMap<number, { name: string; hash: HashAlgorithm; aead: AEADAlgorithm }> = new Map([
  [CipherSuite.TLS_AES_128_GCM_SHA256, { name: "TLS_AES_128_GCM_SHA256", hash: "sha256", aead: "aes-128-gcm" }],
  [CipherSuite.TLS_AES_256_GCM_SHA384, { name: "TLS_AES_256_GCM_SHA384", hash: "sha384", aead: "aes-256-gcm" }],
  [CipherSuite.TLS_CHACHA20_POLY1305_SHA256, { name: "TLS_CHACHA20_POLY1305_SHA256", hash: "sha256", aead: "chacha20-poly1305" }],
]);

/** Random of a ServerHello that is a HelloRetryRequest (RFC 8446 section 4.1.3). */
const HELLO_RETRY_RANDOM = Buffer.from("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c", "hex");

/** Ends of the server random that show a downgrade to TLS 1.2, and to an older version (RFC 8446 section 4.1.3). */
const DOWNGRADE_MARKERS = [Buffer.from("444f574e47524401", "hex"), Buffer.from("444f574e47524400", "hex")];

/** Result of a completed TLS handshake containing negotiated parameters and keys. */
export interface HandshakeResult {
  /** Negotiated ALPN protocol, or `null`. */
  alpnProtocol: string | null;
  /** Negotiated cipher suite name. */
  cipher: string;
  /** Negotiated TLS version string. */
  version: string;
  /** Client application traffic key. */
  clientKey: Buffer;
  /** Client application traffic IV. */
  clientIV: Buffer;
  /** Server application traffic key. */
  serverKey: Buffer;
  /** Server application traffic IV. */
  serverIV: Buffer;
  /** Negotiated AEAD algorithm. */
  aead: AEADAlgorithm;
  /** Server application traffic secret (for KeyUpdate). */
  serverTrafficSecret?: Buffer;
  /** Client application traffic secret (for KeyUpdate). */
  clientTrafficSecret?: Buffer;
  /** Hash algorithm used during handshake (for KeyUpdate). */
  hashAlgorithm?: HashAlgorithm;
  /** Master secret for resumption derivation. */
  masterSecret?: Buffer;
  /** Transcript hash after client Finished (for resumption master secret). */
  clientFinishedHash?: Buffer;
  /** Unprocessed data left over from the handshake record reader. */
  trailingData?: Buffer;
  /** Initial client sequence number for TLS 1.2 (after handshake records). */
  clientSeqStart?: bigint;
  /** Initial server sequence number for TLS 1.2 (after handshake records). */
  serverSeqStart?: bigint;
}

/**
 * Perform a full TLS handshake over a raw TCP socket.
 *
 * Handles TLS 1.3 (and falls back to TLS 1.2) using the custom
 * stealth engine for fingerprint-accurate ClientHello construction.
 *
 * @param {net.Socket} socket - Connected TCP socket.
 * @param {BrowserProfile} profile - Browser profile controlling extension and cipher order.
 * @param {string} hostname - Server hostname for SNI and certificate verification.
 * @param {boolean} insecure - Skip the chain, validity and hostname checks of the certificate.
 * @param {string|string[]} [pinnedPublicKey] - Optional SPKI pin(s) to verify.
 * @param {ECHEncryptionParams} [echParams] - Optional ECH encryption parameters.
 * @param {string[]} [trustedRoots] - Trusted root certificates in PEM format.
 * @returns {Promise<HandshakeResult>} Handshake result with traffic keys and connection metadata.
 */
export async function performHandshake(socket: net.Socket, profile: BrowserProfile, hostname: string, insecure: boolean, pinnedPublicKey?: string | string[], echParams?: ECHEncryptionParams, trustedRoots: readonly string[] = rootCertificates): Promise<HandshakeResult> {
  const policy: ServerCertificatePolicy = { hostname, insecure, pinnedPublicKey, trustedRoots };
  let clientHello: ClientHello = echParams ? buildClientHelloWithECH(profile, hostname, echParams) : buildClientHello(profile, hostname);

  const reader = new HandshakeRecordReader(socket);
  await socketWrite(socket, clientHello.record);

  let { reply, rest } = await readServerHello(reader, Buffer.alloc(0));
  if (negotiateVersion(reply, clientHello.handshakeMessage) === ProtocolVersion.TLS_1_2) {
    if (hasInnerHello(clientHello)) throw rejectedECH();
    const ctx: TLS12HandshakeContext = {
      clientRandom: clientHello.clientRandom,
      serverRandom: reply.random,
      cipherSuite: reply.cipherSuite,
      clientHello: clientHello.handshakeMessage,
      ...policy,
      extendedMasterSecret: reply.extensions.has(ExtensionType.EXTENDED_MASTER_SECRET),
    };
    const alpn = reply.extensions.get(ExtensionType.APPLICATION_LAYER_PROTOCOL_NEGOTIATION);
    const alpnProtocol = alpn ? decodeMessage("ServerHello", () => readAlpn(alpn.data)) : null;
    const result = await performTLS12Handshake(socket, ctx, [clientHello.handshakeMessage, reply.message], reader, rest);
    result.alpnProtocol = alpnProtocol;
    return result;
  }

  const { name: cipher, hash: negotiatedHash, aead } = TLS13_SUITES.get(reply.cipherSuite)!;
  const ccsRecord = writeRecord(RecordType.CHANGE_CIPHER_SPEC, ProtocolVersion.TLS_1_2, Buffer.from([1]));
  const isRetry = reply.isRetry;
  /** Handshake messages before the ServerHello, as the transcript of the connection has them. */
  let transcript = [answeredHello(clientHello)];

  if (isRetry) {
    const request = reply;
    if (rest.length > 0) throw new TLSError("Unexpected data after HelloRetryRequest", AlertDescription.UNEXPECTED_MESSAGE);
    const retry = readRetry(request, clientHello);
    transcript = [messageHash(negotiatedHash, transcript[0]!), request.message];
    if (hasInnerHello(clientHello) && !isECHConfirmed(negotiatedHash, clientHello.innerRandom, transcript.slice(0, 1), request)) throw rejectedECH();

    clientHello = buildRetryClientHello(clientHello, retry);
    transcript.push(answeredHello(clientHello));
    await socketWrite(socket, ccsRecord);
    await socketWrite(socket, clientHello.record);

    ({ reply, rest } = await readServerHello(reader, rest));
    if (reply.isRetry) throw new TLSError("Received second HelloRetryRequest", AlertDescription.UNEXPECTED_MESSAGE);
    if (negotiateVersion(reply, clientHello.handshakeMessage) !== ProtocolVersion.TLS_1_3 || reply.cipherSuite !== request.cipherSuite) {
      throw new TLSError("ServerHello does not match the HelloRetryRequest", AlertDescription.ILLEGAL_PARAMETER);
    }
  }
  if (rest.length > 0) throw new TLSError("Unexpected data after ServerHello", AlertDescription.UNEXPECTED_MESSAGE);

  if (hasInnerHello(clientHello) && !isECHConfirmed(negotiatedHash, clientHello.innerRandom, transcript, reply)) {
    throw isRetry ? new TLSError("ECH acceptance changed after retry", AlertDescription.ILLEGAL_PARAMETER) : rejectedECH();
  }

  const serverShare = readServerShare(reply);
  const clientShare = clientHello.keyShares.find(({ group }) => group === serverShare.group);
  if (!clientShare) throw new TLSError("Invalid server key share", AlertDescription.ILLEGAL_PARAMETER);

  const transcriptHash = createHash(negotiatedHash);
  for (const message of [...transcript, reply.message]) transcriptHash.update(message);

  const { keyLen, ivLen } = keyIVLengths(cipher);

  const sharedSecret = computeSharedSecret(clientShare, serverShare.key);

  const helloHash = Buffer.from(transcriptHash.copy().digest());
  const handshakeKeys = deriveHandshakeKeys(negotiatedHash, sharedSecret, helloHash, keyLen, ivLen);

  let serverSeq = 0n;
  const flight: ServerFlight = {
    next: HandshakeType.ENCRYPTED_EXTENSIONS,
    optional: null,
    finished: false,
    clientHello: answeredHello(clientHello),
    echAccepted: hasInnerHello(clientHello),
    policy,
    transcriptHash,
    hashAlgorithm: negotiatedHash,
    serverHandshakeSecret: deriveSecret(negotiatedHash, handshakeKeys.handshakeSecret, "s hs traffic", helloHash),
    serverPublicKey: null,
    alpnProtocol: null,
  };

  let hsBuffer: Buffer = Buffer.alloc(0);

  while (!flight.finished) {
    const record = await reader.read();

    if (record.type === RecordType.CHANGE_CIPHER_SPEC) {
      checkCompatibilityCCS(record, hsBuffer);
      continue;
    }

    if (record.type === RecordType.ALERT) {
      const desc = record.fragment.length >= 2 ? record.fragment[1] : 0;
      throw new TLSError(`Server alert during handshake: ${desc}`, desc);
    }

    if (record.type !== RecordType.APPLICATION_DATA) {
      throw new TLSError(`Unexpected record type during handshake: ${record.type}`, AlertDescription.UNEXPECTED_MESSAGE);
    }

    const decrypted = unwrapEncryptedRecord(aead, handshakeKeys.serverHandshakeKey, handshakeKeys.serverHandshakeIV, serverSeq++, record);

    if (decrypted.contentType === RecordType.ALERT) {
      throw new TLSError(`Server alert during handshake: ${decrypted.plaintext[1]}`, decrypted.plaintext[1]);
    }
    if (decrypted.contentType !== RecordType.HANDSHAKE) {
      throw new TLSError(`Unexpected record type during handshake: ${decrypted.contentType}`, AlertDescription.UNEXPECTED_MESSAGE);
    }

    hsBuffer = Buffer.concat([hsBuffer, decrypted.plaintext]);
    for (let part = takeHandshakeMessage(hsBuffer); part && !flight.finished; part = takeHandshakeMessage(hsBuffer)) {
      processServerMessage(flight, part.message);
      hsBuffer = part.rest;
    }
  }
  if (hsBuffer.length > 0) throw new TLSError("Unexpected data after the server Finished", AlertDescription.UNEXPECTED_MESSAGE);

  if (!isRetry) await socketWrite(socket, ccsRecord);

  const clientHandshakeSecret = deriveSecret(negotiatedHash, handshakeKeys.handshakeSecret, "c hs traffic", helloHash);

  const serverFinishedHash = Buffer.from(transcriptHash.copy().digest());

  let certificate: Buffer = Buffer.alloc(0);
  if (flight.isCertificateRequested) {
    certificate = Buffer.from([HandshakeType.CERTIFICATE, 0, 0, 4, 0, 0, 0, 0]);
    transcriptHash.update(certificate);
  }

  const finishedHash = Buffer.from(transcriptHash.copy().digest());
  const clientVerifyData = computeFinishedVerifyData(negotiatedHash, clientHandshakeSecret, finishedHash);

  const finishedMsg = new BufferWriter(4 + clientVerifyData.length);
  finishedMsg.writeUInt8(HandshakeType.FINISHED);
  finishedMsg.writeUInt24(clientVerifyData.length);
  finishedMsg.writeBytes(clientVerifyData);
  const finishedMsgBytes = finishedMsg.toBuffer();

  transcriptHash.update(finishedMsgBytes);

  const encryptedFlight = wrapEncryptedRecord(aead, handshakeKeys.clientHandshakeKey, handshakeKeys.clientHandshakeIV, 0n, RecordType.HANDSHAKE, Buffer.concat([certificate, finishedMsgBytes]));
  await socketWrite(socket, encryptedFlight);

  const clientFinishedHash = Buffer.from(transcriptHash.copy().digest());
  const appKeys = deriveApplicationKeys(negotiatedHash, handshakeKeys.masterSecret, serverFinishedHash, keyLen, ivLen);

  return {
    alpnProtocol: flight.alpnProtocol,
    cipher,
    version: "TLSv1.3",
    clientKey: appKeys.clientKey,
    clientIV: appKeys.clientIV,
    serverKey: appKeys.serverKey,
    serverIV: appKeys.serverIV,
    aead,
    serverTrafficSecret: appKeys.serverTrafficSecret,
    clientTrafficSecret: appKeys.clientTrafficSecret,
    hashAlgorithm: negotiatedHash,
    masterSecret: handshakeKeys.masterSecret,
    clientFinishedHash: clientFinishedHash,
    trailingData: reader.release(),
  };
}

interface ServerReply {
  /** Complete handshake message with its header. */
  message: Buffer;
  /** The message is a HelloRetryRequest. */
  isRetry: boolean;
  legacyVersion: number;
  random: Buffer;
  sessionId: Buffer;
  cipherSuite: number;
  compressionMethod: number;
  /** Extension data by type, with the offset of the data in the message. */
  extensions: Map<number, { data: Buffer; offset: number }>;
}

/** Read the ServerHello or HelloRetryRequest that comes next, also when it is split over records. */
async function readServerHello(reader: HandshakeRecordReader, received: Buffer): Promise<{ reply: ServerReply; rest: Buffer }> {
  for (;;) {
    if (received.length > 0 && received[0] !== HandshakeType.SERVER_HELLO) throw unexpectedMessage(HandshakeType.SERVER_HELLO, received[0]!);
    const part = takeHandshakeMessage(received);
    if (part) return { reply: parseServerHello(part.message), rest: part.rest };

    const record = await reader.read();
    if (record.type === RecordType.CHANGE_CIPHER_SPEC) {
      checkCompatibilityCCS(record, received);
      continue;
    }
    if (record.type === RecordType.ALERT) {
      const alertLevel = record.fragment[0];
      const alertDesc = record.fragment[1];
      throw new TLSError(`Server sent alert: level=${alertLevel} desc=${alertDesc}`, alertDesc);
    }
    if (record.type !== RecordType.HANDSHAKE) {
      throw new TLSError("Expected Handshake record, got type " + record.type, AlertDescription.UNEXPECTED_MESSAGE);
    }
    received = Buffer.concat([received, record.fragment]);
  }
}

/** Accept a ChangeCipherSpec that a TLS 1.3 server sends for old middleboxes. It must not split a handshake message (RFC 8446 section 5). */
function checkCompatibilityCCS(record: TLSRecord, incomplete: Buffer): void {
  if (incomplete.length > 0 || record.fragment.length !== 1 || record.fragment[0] !== 1) {
    throw new TLSError("Invalid ChangeCipherSpec", AlertDescription.UNEXPECTED_MESSAGE);
  }
}

function parseServerHello(message: Buffer): ServerReply {
  const isRetry = message.subarray(6, 38).equals(HELLO_RETRY_RANDOM);
  const name = isRetry ? "HelloRetryRequest" : "ServerHello";
  return decodeMessage(name, () => {
    const r = new BufferReader(message, 4);
    const fields = { legacyVersion: r.readUInt16(), random: r.readBytes(32), sessionId: r.readVector8(), cipherSuite: r.readUInt16(), compressionMethod: r.readUInt8() };
    const extensions: ServerReply["extensions"] = new Map();
    if (r.remaining > 0) {
      const length = r.readUInt16();
      if (length !== r.remaining) throw new RangeError("Invalid length of the extensions");
      while (r.remaining > 0) {
        const type = r.readUInt16();
        const offset = r.position + 2;
        const data = r.readVector16();
        if (extensions.has(type)) throw new TLSError(`Duplicate extension in ${name}: ${type}`, AlertDescription.ILLEGAL_PARAMETER);
        extensions.set(type, { data, offset });
      }
    }
    return { message, isRetry, ...fields, extensions };
  });
}

/** Extensions that a server may use in the two forms of a TLS 1.3 ServerHello (RFC 8446 section 4.2). */
const SERVER_HELLO_EXTENSIONS: readonly number[] = [ExtensionType.SUPPORTED_VERSIONS, ExtensionType.KEY_SHARE];
const HELLO_RETRY_EXTENSIONS: readonly number[] = [...SERVER_HELLO_EXTENSIONS, ExtensionType.COOKIE, ExtensionType.ENCRYPTED_CLIENT_HELLO];

/** Return the protocol version that the server selected. The version, cipher suite and extensions must fit the ClientHello. */
function negotiateVersion(reply: ServerReply, clientHello: Buffer): number {
  const name = reply.isRetry ? "HelloRetryRequest" : "ServerHello";
  const illegal = (reason: string) => new TLSError(`Invalid ${name} selection: ${reason}`, AlertDescription.ILLEGAL_PARAMETER);
  const offer = readClientOffer(clientHello);

  const selected = reply.extensions.get(ExtensionType.SUPPORTED_VERSIONS)?.data;
  if (!selected && reply.isRetry) throw new TLSError("Missing supported_versions in HelloRetryRequest", AlertDescription.MISSING_EXTENSION);
  if (selected && selected.length !== 2) throw new TLSError(`Malformed ${name} message`, AlertDescription.DECODE_ERROR);
  const version = selected ? selected.readUInt16BE(0) : reply.legacyVersion;

  if (version !== ProtocolVersion.TLS_1_3 && offer.versions.includes(ProtocolVersion.TLS_1_3) && DOWNGRADE_MARKERS.some((marker) => reply.random.subarray(24).equals(marker))) {
    throw new TLSError("TLS downgrade detected", AlertDescription.ILLEGAL_PARAMETER);
  }
  if (!offer.versions.includes(version) || version !== (selected ? ProtocolVersion.TLS_1_3 : ProtocolVersion.TLS_1_2)) {
    throw selected ? illegal("version") : new TLSError(`Unsupported TLS version: 0x${version.toString(16)}`, AlertDescription.PROTOCOL_VERSION);
  }
  const isTLS13 = version === ProtocolVersion.TLS_1_3;
  if (!offer.cipherSuites.includes(reply.cipherSuite) || TLS13_SUITES.has(reply.cipherSuite) !== isTLS13) throw illegal("cipher suite");
  if (reply.compressionMethod !== 0) throw illegal("compression method");
  if (isTLS13 && (reply.legacyVersion !== ProtocolVersion.TLS_1_2 || !reply.sessionId.equals(offer.sessionId))) throw illegal("session ID");

  const allowed = reply.isRetry ? HELLO_RETRY_EXTENSIONS : isTLS13 ? SERVER_HELLO_EXTENSIONS : offer.extensionTypes;
  for (const type of reply.extensions.keys()) {
    const isRequested = offer.extensionTypes.includes(type) || (reply.isRetry && type === ExtensionType.COOKIE);
    if (!isRequested) throw new TLSError(`Unsolicited extension in ${name}: ${type}`, AlertDescription.UNSUPPORTED_EXTENSION);
    if (!allowed.includes(type)) throw illegal(`extension ${type}`);
  }
  return version;
}

/** Read what a HelloRetryRequest asks for. The client must have offered the group without a key share for it. */
function readRetry(request: ServerReply, first: ClientHello): HelloRetry {
  const share = request.extensions.get(ExtensionType.KEY_SHARE)?.data;
  const cookie = request.extensions.get(ExtensionType.COOKIE)?.data;
  const ech = request.extensions.get(ExtensionType.ENCRYPTED_CLIENT_HELLO)?.data;
  const isCookieValid = !cookie || (cookie.length > 2 && cookie.readUInt16BE(0) === cookie.length - 2);
  if ((share && share.length !== 2) || (ech && ech.length !== 8) || !isCookieValid) {
    throw new TLSError("Malformed HelloRetryRequest message", AlertDescription.DECODE_ERROR);
  }

  const group = share?.readUInt16BE(0);
  const canShare = group === undefined || (readOfferedValues(first.handshakeMessage, ExtensionType.SUPPORTED_GROUPS).includes(group) && !first.keyShares.some((entry) => entry.group === group) && generateKeyShare(group) !== null);
  if (!canShare || (group === undefined && !cookie)) throw new TLSError("Invalid HelloRetryRequest selection", AlertDescription.ILLEGAL_PARAMETER);
  return { group, cookie };
}

function readServerShare(reply: ServerReply): { group: number; key: Buffer } {
  const extension = reply.extensions.get(ExtensionType.KEY_SHARE);
  if (!extension) throw new TLSError("Missing key_share in ServerHello", AlertDescription.MISSING_EXTENSION);
  return decodeMessage("ServerHello", () => {
    const r = new BufferReader(extension.data);
    const share = { group: r.readUInt16(), key: r.readVector16() };
    if (share.key.length === 0 || r.remaining > 0) throw new RangeError("Invalid key share");
    return share;
  });
}

/** Return the ClientHello that the transcript uses. The handshake goes on only if the server accepted ECH, so this is the inner one. */
function answeredHello(hello: ClientHello): Buffer {
  return hasInnerHello(hello) ? hello.innerHandshakeMessage : hello.handshakeMessage;
}

/** Return the message that replaces the first ClientHello in the transcript after a retry (RFC 8446 section 4.4.1). */
function messageHash(hash: HashAlgorithm, message: Buffer): Buffer {
  const digest = createHash(hash).update(message).digest();
  return Buffer.concat([Buffer.from([HandshakeType.MESSAGE_HASH, 0, 0, digest.length]), digest]);
}

/** The outer ClientHello has only the public name, so the connection must end before anything else is sent. */
function rejectedECH(): TLSError {
  return new TLSError("Server rejected ECH", AlertDescription.ECH_REQUIRED);
}

/** Check that the server decrypted the inner ClientHello (RFC 9849 section 7.2). The confirmation is hashed as zeros. */
function isECHConfirmed(hash: HashAlgorithm, innerRandom: Buffer, transcript: Buffer[], reply: ServerReply): boolean {
  let offset = 30;
  if (reply.isRetry) {
    const extension = reply.extensions.get(ExtensionType.ENCRYPTED_CLIENT_HELLO);
    if (!extension) return false;
    offset = extension.offset;
  }
  const message = Buffer.from(reply.message);
  const confirmation = Buffer.from(message.subarray(offset, offset + 8));
  message.fill(0, offset, offset + 8);

  const digest = createHash(hash);
  for (const part of [...transcript, message]) digest.update(part);
  const secret = hkdfExtract(hash, zeroKey(hash), innerRandom);
  const label = reply.isRetry ? "hrr ech accept confirmation" : "ech accept confirmation";
  return timingSafeEqual(confirmation, hkdfExpandLabel(hash, secret, label, digest.digest(), 8));
}

/** Return the first protocol of an ALPN extension, or `null` for an empty list. */
function readAlpn(data: Buffer): string | null {
  const list = new BufferReader(new BufferReader(data).readVector16());
  return list.remaining > 0 ? list.readVector8().toString("ascii") : null;
}

/** Read the ALPN protocol from EncryptedExtensions, and check the ECH configurations that the server can send there. */
function readEncryptedExtensions(body: Buffer, { clientHello, echAccepted }: ServerFlight): string | null {
  return decodeMessage("EncryptedExtensions", () => {
    let alpn: string | null = null;
    const message = new BufferReader(body);
    const extensions = new BufferReader(message.readVector16());
    if (message.remaining > 0) throw new RangeError("Unexpected data after the extensions");
    while (extensions.remaining > 0) {
      const type = extensions.readUInt16();
      const data = extensions.readVector16();
      if (type === ExtensionType.APPLICATION_LAYER_PROTOCOL_NEGOTIATION) {
        alpn = readAlpn(data);
      } else if (type === ExtensionType.ENCRYPTED_CLIENT_HELLO) {
        if (echAccepted || !readClientOffer(clientHello).extensionTypes.includes(type)) {
          throw new TLSError("Unexpected ECH in EncryptedExtensions", AlertDescription.UNSUPPORTED_EXTENSION);
        }
        readECHConfigList(data);
      }
    }
    return alpn;
  });
}

function socketWrite(socket: net.Socket, data: Buffer): Promise<void> {
  return new Promise((resolve, reject) => {
    socket.write(data, (err) => {
      if (err) reject(new TLSError(err.message));
      else resolve();
    });
  });
}

export class HandshakeRecordReader {
  private buffer: Buffer = Buffer.alloc(0);
  private readonly socket: net.Socket;
  private listening = false;
  private pending: { resolve: (r: TLSRecord) => void; reject: (e: Error) => void } | null = null;
  private closed = false;
  private closeError: Error | null = null;

  constructor(socket: net.Socket) {
    this.socket = socket;
  }

  /**
   * Stop listening to the socket and return the bytes that follow the last record.
   * The caller must attach its own "data" listener before the next event of the socket.
   */
  release(): Buffer {
    this.socket.removeListener("data", this.onData);
    this.socket.removeListener("error", this.onError);
    this.socket.removeListener("close", this.onClose);
    return this.buffer;
  }

  /** Start buffering data from the socket immediately to prevent event loss. */
  startListening(): void {
    if (this.listening) return;
    this.listening = true;

    this.socket.on("data", this.onData);
    this.socket.once("error", this.onError);
    this.socket.once("close", this.onClose);
  }

  private readonly onData = (chunk: Buffer): void => {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    this.tryResolve();
  };

  private readonly onError = (err: Error): void => {
    this.closed = true;
    this.closeError = err;
    if (this.pending) {
      const p = this.pending;
      this.pending = null;
      p.reject(new TLSError(err.message));
    }
  };

  private readonly onClose = (): void => {
    this.closed = true;
    if (this.pending) {
      const p = this.pending;
      this.pending = null;
      p.reject(new TLSError("Connection closed during handshake"));
    }
  };

  private tryResolve(): void {
    if (!this.pending) return;
    const result = readRecord(this.buffer, 0);
    if (result) {
      const p = this.pending;
      this.pending = null;
      this.buffer = Buffer.from(this.buffer.subarray(result.bytesRead));
      p.resolve(result.record);
    }
  }

  read(): Promise<TLSRecord> {
    this.startListening();

    const result = readRecord(this.buffer, 0);
    if (result) {
      this.buffer = Buffer.from(this.buffer.subarray(result.bytesRead));
      return Promise.resolve(result.record);
    }

    if (this.closed) {
      return Promise.reject(this.closeError ?? new TLSError("Connection closed during handshake"));
    }

    return new Promise((resolve, reject) => {
      this.pending = { resolve, reject };
    });
  }
}

/** Split the first handshake message from a buffer. Returns `null` while the message is incomplete. */
export function takeHandshakeMessage(data: Buffer): { message: Buffer; rest: Buffer } | null {
  if (data.length < 4) return null;
  const end = 4 + data.readUIntBE(1, 3);
  return data.length < end ? null : { message: data.subarray(0, end), rest: data.subarray(end) };
}

function handshakeMessageName(type: number): string {
  const key = Object.entries(HandshakeType).find(([, value]) => value === type)?.[0];
  return key ? key.toLowerCase().replace(/(?:^|_)(\w)/g, (_, letter: string) => letter.toUpperCase()) : `handshake type ${type}`;
}

/** Build the error for a handshake message that is missing, repeated or out of order. */
export function unexpectedMessage(expected: number, actual: number): TLSError {
  return new TLSError(`Expected ${handshakeMessageName(expected)}, got ${handshakeMessageName(actual)}`, AlertDescription.UNEXPECTED_MESSAGE);
}

/** State of the encrypted messages that a TLS 1.3 server sends, from EncryptedExtensions to Finished. */
export interface ServerFlight {
  /** Type of the message that must come next. */
  next: number;
  /** Type of a message that may come once before the next one. */
  optional: number | null;
  /** The server sent a CertificateRequest, so the client must send a Certificate. */
  isCertificateRequested?: boolean;
  /** The server Finished was verified. */
  finished: boolean;
  /** ClientHello handshake message that the server answered. */
  clientHello: Buffer;
  /** The server accepted the encrypted inner ClientHello. */
  echAccepted?: boolean;
  /** Rules for the server certificate. */
  policy: ServerCertificatePolicy;
  /** Hash of all handshake messages so far. */
  transcriptHash: Hash;
  /** Hash algorithm of the cipher suite. */
  hashAlgorithm: HashAlgorithm;
  /** Server handshake traffic secret, for the Finished check. */
  serverHandshakeSecret: Buffer;
  /** Key of the accepted server certificate. */
  serverPublicKey: KeyObject | null;
  /** Negotiated ALPN protocol, or `null`. */
  alpnProtocol: string | null;
}

/**
 * Check one complete message of the server flight and add it to the transcript.
 *
 * No PSK is offered, so the server must send a certificate and prove that it has the private key
 * (RFC 8446 section 4.4). The `insecure` option does not change the required messages.
 *
 * @param {ServerFlight} flight - State of the flight. The function updates it.
 * @param {Buffer} message - Complete handshake message with its header.
 */
export function processServerMessage(flight: ServerFlight, message: Buffer): void {
  const type = message[0]!;
  const body = message.subarray(4);
  const isCompressed = type === HandshakeType.COMPRESSED_CERTIFICATE && flight.next === HandshakeType.CERTIFICATE;

  if (type === flight.optional) {
    flight.optional = null;
    if (decodeMessage("CertificateRequest", () => new BufferReader(body).readVector8()).length > 0) throw new TLSError("Invalid context in CertificateRequest", AlertDescription.ILLEGAL_PARAMETER);
    flight.isCertificateRequested = true;
  } else if (type !== flight.next && !isCompressed) {
    throw unexpectedMessage(flight.next, type);
  } else if (type === HandshakeType.ENCRYPTED_EXTENSIONS) {
    flight.alpnProtocol = readEncryptedExtensions(body, flight);
    flight.next = HandshakeType.CERTIFICATE;
    flight.optional = HandshakeType.CERTIFICATE_REQUEST;
  } else if (type === HandshakeType.CERTIFICATE_VERIFY) {
    verifyCertificateVerify(body, flight);
    flight.next = HandshakeType.FINISHED;
  } else if (type === HandshakeType.FINISHED) {
    const expected = computeFinishedVerifyData(flight.hashAlgorithm, flight.serverHandshakeSecret, flight.transcriptHash.copy().digest());
    if (body.length !== expected.length || !timingSafeEqual(body, expected)) {
      throw new TLSError("Server Finished verify_data mismatch", AlertDescription.DECRYPT_ERROR);
    }
    flight.finished = true;
  } else {
    const certificate = isCompressed ? decompressCertificate(body, flight.clientHello) : body;
    flight.serverPublicKey = authenticateServerCertificate(certificate, ProtocolVersion.TLS_1_3, flight.policy);
    flight.next = HandshakeType.CERTIFICATE_VERIFY;
    flight.optional = null;
  }

  flight.transcriptHash.update(message);
}

/** Check the signature over the messages before CertificateVerify (RFC 8446 section 4.4.3). */
function verifyCertificateVerify(body: Buffer, { serverPublicKey, transcriptHash, clientHello }: ServerFlight): void {
  const { scheme, signature } = decodeMessage("CertificateVerify", () => {
    const r = new BufferReader(body);
    const fields = { scheme: r.readUInt16(), signature: r.readVector16() };
    if (r.remaining > 0) throw new RangeError("Unexpected data after the signature");
    return fields;
  });
  const content = Buffer.concat([Buffer.alloc(64, 0x20), Buffer.from("TLS 1.3, server CertificateVerify\x00"), transcriptHash.copy().digest()]);
  verifyServerProof({ message: "CertificateVerify", version: ProtocolVersion.TLS_1_3, scheme, signature, content, key: serverPublicKey!, clientHello });
}
