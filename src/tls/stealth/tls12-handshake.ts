import { createHash, createHmac, createCipheriv, createDecipheriv, timingSafeEqual, type CipherGCMTypes, type KeyObject } from "node:crypto";
import * as net from "node:net";
import { BufferReader } from "../../utils/buffer-reader.js";
import { BufferWriter } from "../../utils/buffer-writer.js";
import { RecordType, HandshakeType, ProtocolVersion, AlertDescription, ExtensionType } from "../constants.js";
import { TLSError } from "../../core/errors.js";
import { readRecord, writeRecord, type TLSRecord } from "./record-layer.js";
import type { AEADAlgorithm } from "./record-layer.js";
import { computeSharedSecret, generateKeyShare, readOfferedValues } from "./client-hello.js";
import { authenticateServerCertificate, decodeMessage, verifyServerProof, type ServerCertificatePolicy } from "./certificate.js";
import { takeHandshakeMessage, unexpectedMessage, type HandshakeRecordReader, type HandshakeResult } from "./handshake.js";

interface TLS12CipherInfo {
  kx: "ECDHE";
  auth: "RSA" | "ECDSA";
  aead: AEADAlgorithm;
  hash: "sha256" | "sha384";
  keyLen: number;
  ivLen: number;
  isAEAD: true;
}

function tls12CipherInfo(suite: number): TLS12CipherInfo | null {
  switch (suite) {
    case 0xc02f:
      return { kx: "ECDHE", auth: "RSA", aead: "aes-128-gcm", hash: "sha256", keyLen: 16, ivLen: 4, isAEAD: true };
    case 0xc030:
      return { kx: "ECDHE", auth: "RSA", aead: "aes-256-gcm", hash: "sha384", keyLen: 32, ivLen: 4, isAEAD: true };
    case 0xc02b:
      return { kx: "ECDHE", auth: "ECDSA", aead: "aes-128-gcm", hash: "sha256", keyLen: 16, ivLen: 4, isAEAD: true };
    case 0xc02c:
      return { kx: "ECDHE", auth: "ECDSA", aead: "aes-256-gcm", hash: "sha384", keyLen: 32, ivLen: 4, isAEAD: true };
    case 0xcca8:
      return { kx: "ECDHE", auth: "RSA", aead: "chacha20-poly1305", hash: "sha256", keyLen: 32, ivLen: 12, isAEAD: true };
    case 0xcca9:
      return { kx: "ECDHE", auth: "ECDSA", aead: "chacha20-poly1305", hash: "sha256", keyLen: 32, ivLen: 12, isAEAD: true };
    default:
      return null;
  }
}

function tls12CipherName(suite: number): string {
  switch (suite) {
    case 0xc02f:
      return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
    case 0xc030:
      return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384";
    case 0xc02b:
      return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256";
    case 0xc02c:
      return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384";
    case 0xcca8:
      return "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256";
    case 0xcca9:
      return "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256";
    default:
      return "unknown";
  }
}

function pHash(alg: string, secret: Buffer, seed: Buffer, length: number): Buffer {
  const result = Buffer.alloc(length);
  let a = seed;
  let offset = 0;
  while (offset < length) {
    a = Buffer.from(createHmac(alg, secret).update(a).digest());
    const output = Buffer.from(
      createHmac(alg, secret)
        .update(Buffer.concat([a, seed]))
        .digest(),
    );
    const toCopy = Math.min(output.length, length - offset);
    output.copy(result, offset, 0, toCopy);
    offset += toCopy;
  }
  return result;
}

function tls12PRF(alg: "sha256" | "sha384", secret: Buffer, label: string, seed: Buffer, length: number): Buffer {
  const labelBuf = Buffer.from(label, "ascii");
  const fullSeed = Buffer.concat([labelBuf, seed]);
  return pHash(alg, secret, fullSeed, length);
}

interface ECDHEParams {
  curveId: number;
  serverPublicKey: Buffer;
  signatureScheme: number;
  signature: Buffer;
  signedParams: Buffer;
}

function parseServerKeyExchange(body: Buffer): ECDHEParams {
  const r = new BufferReader(body);
  const curveType = r.readUInt8();
  if (curveType !== 3) throw new TLSError("Expected named_curve in ServerKeyExchange");
  const paramsStart = 0;
  const curveId = r.readUInt16();
  const pubLen = r.readUInt8();
  const serverPublicKey = Buffer.from(r.readBytes(pubLen));
  const signedParams = body.subarray(paramsStart, r.position);

  const signatureScheme = r.readUInt16();
  const sigLen = r.readUInt16();
  const signature = Buffer.from(r.readBytes(sigLen));
  if (r.remaining > 0) throw new RangeError("Unexpected data after the signature");

  return { curveId, serverPublicKey, signatureScheme, signature, signedParams };
}

function socketWrite(socket: net.Socket, data: Buffer): Promise<void> {
  return new Promise((resolve, reject) => {
    socket.write(data, (err) => {
      if (err) reject(new TLSError(err.message));
      else resolve();
    });
  });
}

const AEAD_TAG_SIZE = 16;

/** Encryption of the records in one direction. */
export interface TLS12RecordCrypto {
  encrypt(seqNum: bigint, contentType: number, plaintext: Buffer): Buffer;
  decrypt(seqNum: bigint, contentType: number, ciphertext: Buffer): Buffer;
}

function buildGCMNonce(implicitIV: Buffer, explicitNonce: Buffer): Buffer {
  return Buffer.concat([implicitIV, explicitNonce]);
}

function buildChaCha20Nonce(iv: Buffer, seqNum: bigint): Buffer {
  const nonce = Buffer.from(iv);
  const seqBuf = Buffer.alloc(8);
  seqBuf.writeBigUInt64BE(seqNum);
  for (let i = 0; i < 8; i++) {
    nonce[nonce.length - 8 + i]! ^= seqBuf[i]!;
  }
  return nonce;
}

function buildTLS12AAD(seqNum: bigint, contentType: number, version: number, length: number): Buffer {
  const aad = Buffer.alloc(13);
  aad.writeBigUInt64BE(seqNum, 0);
  aad[8] = contentType;
  aad.writeUInt16BE(version, 9);
  aad.writeUInt16BE(length, 11);
  return aad;
}

/**
 * Create the record encryption of TLS 1.2 for one direction.
 *
 * @param {AEADAlgorithm} aead - AEAD algorithm of the cipher suite.
 * @param {Buffer} key - Write key of the direction.
 * @param {Buffer} iv - Write IV of the direction.
 * @returns {TLS12RecordCrypto} Functions that encrypt and decrypt a record.
 */
export function createTLS12RecordCrypto(aead: AEADAlgorithm, key: Buffer, iv: Buffer): TLS12RecordCrypto {
  const isChaCha = aead === "chacha20-poly1305";

  return {
    encrypt(seqNum: bigint, contentType: number, plaintext: Buffer): Buffer {
      let nonce: Buffer;
      let prefix: Buffer;

      if (isChaCha) {
        nonce = buildChaCha20Nonce(iv, seqNum);
        prefix = Buffer.alloc(0);
      } else {
        const explicitNonce = Buffer.alloc(8);
        explicitNonce.writeBigUInt64BE(seqNum);
        nonce = buildGCMNonce(iv, explicitNonce);
        prefix = explicitNonce;
      }

      const aad = buildTLS12AAD(seqNum, contentType, ProtocolVersion.TLS_1_2, plaintext.length);
      const cipher = createCipheriv(aead as CipherGCMTypes, key, nonce, { authTagLength: AEAD_TAG_SIZE });
      cipher.setAAD(aad);
      const encrypted = cipher.update(plaintext);
      const final = cipher.final();
      const tag = cipher.getAuthTag();
      return Buffer.concat([prefix, encrypted, final, tag]);
    },

    decrypt(seqNum: bigint, contentType: number, ciphertext: Buffer): Buffer {
      let nonce: Buffer;
      let encData: Buffer;

      if (isChaCha) {
        nonce = buildChaCha20Nonce(iv, seqNum);
        encData = ciphertext;
      } else {
        if (ciphertext.length < 8 + AEAD_TAG_SIZE) throw new TLSError("TLS 1.2 record too short for GCM");
        const explicitNonce = ciphertext.subarray(0, 8);
        nonce = buildGCMNonce(iv, explicitNonce);
        encData = ciphertext.subarray(8);
      }

      if (encData.length < AEAD_TAG_SIZE) throw new TLSError("TLS 1.2 record too short for AEAD tag");
      const encryptedData = encData.subarray(0, encData.length - AEAD_TAG_SIZE);
      const tag = encData.subarray(encData.length - AEAD_TAG_SIZE);

      const plaintextLen = encryptedData.length;
      const aad = buildTLS12AAD(seqNum, contentType, ProtocolVersion.TLS_1_2, plaintextLen);

      const decipher = createDecipheriv(aead as CipherGCMTypes, key, nonce, { authTagLength: AEAD_TAG_SIZE });
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      try {
        const decrypted = decipher.update(encryptedData);
        const final = decipher.final();
        return Buffer.concat([decrypted, final]);
      } catch {
        throw new TLSError("TLS 1.2 AEAD decryption failed");
      }
    },
  };
}

function verifyServerKeyExchange(params: ECDHEParams, key: KeyObject, auth: TLS12CipherInfo["auth"], { clientRandom, serverRandom, clientHello }: TLS12HandshakeContext): void {
  if ((auth === "RSA") !== (key.asymmetricKeyType?.startsWith("rsa") === true)) {
    throw new TLSError("The key of the certificate does not match the cipher suite", AlertDescription.ILLEGAL_PARAMETER);
  }
  const content = Buffer.concat([clientRandom, serverRandom, params.signedParams]);
  verifyServerProof({ message: "ServerKeyExchange", version: ProtocolVersion.TLS_1_2, scheme: params.signatureScheme, signature: params.signature, content, key, clientHello });
}

/** Context state for a TLS 1.2 handshake. */
export interface TLS12HandshakeContext extends ServerCertificatePolicy {
  /** Client random bytes from the ClientHello. */
  clientRandom: Buffer;
  /** Server random bytes from the ServerHello. */
  serverRandom: Buffer;
  /** Negotiated cipher suite identifier. */
  cipherSuite: number;
  /** ClientHello handshake message that the server answered. */
  clientHello: Buffer;
  /** Server agreed to RFC 7627 extended master secret. */
  extendedMasterSecret?: boolean;
}

/**
 * Complete a TLS 1.2 handshake using ECDHE key exchange.
 *
 * @param {net.Socket} socket - Connected TCP socket.
 * @param {TLS12HandshakeContext} ctx - Handshake context from the ServerHello.
 * @param {Buffer[]} handshakeMessages - Accumulated handshake messages so far.
 * @param {HandshakeRecordReader} reader - Record reader of the connection.
 * @param {Buffer} received - Handshake bytes that followed the ServerHello in its record.
 * @returns {Promise<HandshakeResult>} Handshake result with negotiated keys and metadata.
 */
export async function performTLS12Handshake(socket: net.Socket, ctx: TLS12HandshakeContext, handshakeMessages: Buffer[], reader: HandshakeRecordReader, received: Buffer): Promise<HandshakeResult> {
  const info = tls12CipherInfo(ctx.cipherSuite);
  if (!info) throw new TLSError(`Unsupported TLS 1.2 cipher suite: 0x${ctx.cipherSuite.toString(16)}`);

  const prfAlg = info.hash;
  let serverPublicKey: KeyObject | null = null;
  let ecdhParams: ECDHEParams | null = null;
  let next: number = HandshakeType.CERTIFICATE;
  let optional: number | null = null;
  let gotServerHelloDone = false;
  let isCertificateRequested = false;

  const allHandshakeMessages = [...handshakeMessages];

  for (;;) {
    for (let part = takeHandshakeMessage(received); part && !gotServerHelloDone; part = takeHandshakeMessage(received)) {
      const type = part.message[0]!;
      const body = part.message.subarray(4);

      if (type === optional) {
        optional = null;
        isCertificateRequested = type === HandshakeType.CERTIFICATE_REQUEST;
      } else if (type !== next) {
        throw unexpectedMessage(next, type);
      } else if (type === HandshakeType.CERTIFICATE) {
        serverPublicKey = authenticateServerCertificate(body, ProtocolVersion.TLS_1_2, ctx);
        next = HandshakeType.SERVER_KEY_EXCHANGE;
        optional = HandshakeType.CERTIFICATE_STATUS;
      } else if (type === HandshakeType.SERVER_KEY_EXCHANGE) {
        ecdhParams = decodeMessage("ServerKeyExchange", () => parseServerKeyExchange(body));
        verifyServerKeyExchange(ecdhParams, serverPublicKey!, info.auth, ctx);
        next = HandshakeType.SERVER_HELLO_DONE;
        optional = HandshakeType.CERTIFICATE_REQUEST;
      } else {
        gotServerHelloDone = true;
      }

      allHandshakeMessages.push(Buffer.from(part.message));
      received = part.rest;
    }
    if (gotServerHelloDone) break;

    const record = await reader.read();

    if (record.type === RecordType.ALERT) {
      const desc = record.fragment.length >= 2 ? record.fragment[1] : 0;
      throw new TLSError(`Server alert during TLS 1.2 handshake: ${desc}`, desc);
    }

    if (record.type !== RecordType.HANDSHAKE) {
      throw new TLSError(`Unexpected record type in TLS 1.2 handshake: ${record.type}`);
    }

    received = Buffer.concat([received, record.fragment]);
  }
  if (received.length > 0) throw new TLSError("Unexpected data after ServerHelloDone", AlertDescription.UNEXPECTED_MESSAGE);

  if (!ecdhParams) throw new TLSError("Server did not send ServerKeyExchange");

  const isGroupOffered = readOfferedValues(ctx.clientHello, ExtensionType.SUPPORTED_GROUPS).includes(ecdhParams.curveId);
  const share = isGroupOffered ? generateKeyShare(ecdhParams.curveId) : null;
  if (!share) throw new TLSError(`Unsupported curve in ServerKeyExchange: 0x${ecdhParams.curveId.toString(16)}`, AlertDescription.ILLEGAL_PARAMETER);
  const clientPubKey = share.publicKey;
  const preMasterSecret = computeSharedSecret(share, ecdhParams.serverPublicKey);

  if (isCertificateRequested) {
    const certificate = wrapHandshakeMessage(HandshakeType.CERTIFICATE, Buffer.alloc(3));
    allHandshakeMessages.push(certificate);
    await socketWrite(socket, writeRecord(RecordType.HANDSHAKE, ProtocolVersion.TLS_1_2, certificate));
  }

  const ckeBody = new BufferWriter(1 + clientPubKey.length);
  ckeBody.writeUInt8(clientPubKey.length);
  ckeBody.writeBytes(clientPubKey);
  const ckeMsg = wrapHandshakeMessage(16, ckeBody.toBuffer());
  allHandshakeMessages.push(ckeMsg);

  const ckeRecord = writeRecord(RecordType.HANDSHAKE, ProtocolVersion.TLS_1_2, ckeMsg);
  await socketWrite(socket, ckeRecord);

  let masterSecret: Buffer;
  if (ctx.extendedMasterSecret) {
    const sessionHash = createHash(prfAlg).update(Buffer.concat(allHandshakeMessages)).digest();
    masterSecret = tls12PRF(prfAlg, preMasterSecret, "extended master secret", sessionHash, 48);
  } else {
    const seed = Buffer.concat([ctx.clientRandom, ctx.serverRandom]);
    masterSecret = tls12PRF(prfAlg, preMasterSecret, "master secret", seed, 48);
  }

  const keyBlockLen = (info.keyLen + info.ivLen) * 2;
  const keySeed = Buffer.concat([ctx.serverRandom, ctx.clientRandom]);
  const keyBlock = tls12PRF(prfAlg, masterSecret, "key expansion", keySeed, keyBlockLen);

  let kbOffset = 0;
  const clientWriteKey = keyBlock.subarray(kbOffset, kbOffset + info.keyLen);
  kbOffset += info.keyLen;
  const serverWriteKey = keyBlock.subarray(kbOffset, kbOffset + info.keyLen);
  kbOffset += info.keyLen;
  const clientWriteIV = keyBlock.subarray(kbOffset, kbOffset + info.ivLen);
  kbOffset += info.ivLen;
  const serverWriteIV = keyBlock.subarray(kbOffset, kbOffset + info.ivLen);

  const ccsRecord = writeRecord(RecordType.CHANGE_CIPHER_SPEC, ProtocolVersion.TLS_1_2, Buffer.from([1]));
  await socketWrite(socket, ccsRecord);

  const clientCrypto = createTLS12RecordCrypto(info.aead, clientWriteKey, clientWriteIV);

  const transcriptForFinished = Buffer.concat(allHandshakeMessages);
  const transcriptHash = createHash(prfAlg).update(transcriptForFinished).digest();
  const clientVerifyData = tls12PRF(prfAlg, masterSecret, "client finished", transcriptHash, 12);

  const finishedMsg = wrapHandshakeMessage(HandshakeType.FINISHED, clientVerifyData);
  allHandshakeMessages.push(finishedMsg);

  const encryptedFinished = clientCrypto.encrypt(0n, RecordType.HANDSHAKE, finishedMsg);
  const finishedRecord = writeRecord(RecordType.HANDSHAKE, ProtocolVersion.TLS_1_2, encryptedFinished);
  await socketWrite(socket, finishedRecord);

  const serverCrypto = createTLS12RecordCrypto(info.aead, serverWriteKey, serverWriteIV);
  const serverSeq = await readServerFinished(reader, serverCrypto, (tickets) => {
    const serverTranscriptHash = createHash(prfAlg)
      .update(Buffer.concat([...allHandshakeMessages, tickets]))
      .digest();
    return tls12PRF(prfAlg, masterSecret, "server finished", serverTranscriptHash, 12);
  });

  return {
    alpnProtocol: null,
    cipher: tls12CipherName(ctx.cipherSuite),
    version: "TLSv1.2",
    clientKey: Buffer.from(clientWriteKey),
    clientIV: Buffer.from(clientWriteIV),
    serverKey: Buffer.from(serverWriteKey),
    serverIV: Buffer.from(serverWriteIV),
    aead: info.aead,
    trailingData: reader.release(),
    clientSeqStart: 1n,
    serverSeqStart: serverSeq,
  };
}

/** Size of the verify_data of every supported cipher suite. */
const VERIFY_DATA_LENGTH = 12;

/**
 * Read the last messages of the server: optional NewSessionTicket messages, ChangeCipherSpec and the encrypted Finished.
 *
 * @param {Pick<HandshakeRecordReader, "read">} reader - Record reader of the connection.
 * @param {TLS12RecordCrypto} crypto - Decryption of the server records.
 * @param {Function} computeVerifyData - Return the expected verify_data for the bytes of the NewSessionTicket messages.
 * @returns {Promise<bigint>} Number of encrypted records that were read.
 */
export async function readServerFinished(reader: Pick<HandshakeRecordReader, "read">, crypto: TLS12RecordCrypto, computeVerifyData: (tickets: Buffer) => Buffer): Promise<bigint> {
  const tickets: Buffer[] = [];
  let received: Buffer = Buffer.alloc(0);
  let finished: Buffer = Buffer.alloc(0);
  let isEncrypted = false;
  let sequence = 0n;

  for (;;) {
    const record = await reader.read();
    const isCCS = record.type === RecordType.CHANGE_CIPHER_SPEC;
    const fragment = isEncrypted && !isCCS ? crypto.decrypt(sequence++, record.type, record.fragment) : record.fragment;

    if (record.type === RecordType.ALERT) {
      const desc = fragment.length >= 2 ? fragment[1] : 0;
      throw new TLSError(`Server alert: ${desc}`, desc);
    }

    if (isCCS) {
      if (isEncrypted || fragment.length !== 1 || fragment[0] !== 1 || received.length > 0) throw new TLSError("Invalid ChangeCipherSpec", AlertDescription.UNEXPECTED_MESSAGE);
      isEncrypted = true;
      continue;
    }
    if (record.type !== RecordType.HANDSHAKE) {
      throw new TLSError(`Unexpected record type in TLS 1.2 handshake: ${record.type}`, AlertDescription.UNEXPECTED_MESSAGE);
    }

    if (!isEncrypted) {
      received = Buffer.concat([received, fragment]);
      for (let part = takeHandshakeMessage(received); part; part = takeHandshakeMessage(received)) {
        if (part.message[0] !== HandshakeType.NEW_SESSION_TICKET) throw unexpectedMessage(HandshakeType.FINISHED, part.message[0]!);
        tickets.push(part.message);
        received = part.rest;
      }
      continue;
    }

    finished = Buffer.concat([finished, fragment]);
    if (finished.length > 0 && finished[0] !== HandshakeType.FINISHED) throw unexpectedMessage(HandshakeType.FINISHED, finished[0]!);
    if (finished.length < 4) continue;
    if (finished.readUIntBE(1, 3) !== VERIFY_DATA_LENGTH) throw new TLSError("Malformed Finished message", AlertDescription.DECODE_ERROR);
    if (finished.length < 4 + VERIFY_DATA_LENGTH) continue;
    if (finished.length > 4 + VERIFY_DATA_LENGTH) throw new TLSError("Unexpected data after the server Finished", AlertDescription.UNEXPECTED_MESSAGE);
    if (!timingSafeEqual(finished.subarray(4), computeVerifyData(Buffer.concat(tickets)))) {
      throw new TLSError("Server Finished verify_data mismatch", AlertDescription.DECRYPT_ERROR);
    }
    return sequence;
  }
}

function wrapHandshakeMessage(type: number, body: Buffer): Buffer {
  const msg = Buffer.alloc(4 + body.length);
  msg[0] = type;
  msg[1] = (body.length >> 16) & 0xff;
  msg[2] = (body.length >> 8) & 0xff;
  msg[3] = body.length & 0xff;
  body.copy(msg, 4);
  return msg;
}
