import * as net from "node:net";
import { createCipheriv, createDecipheriv, type CipherGCMTypes } from "node:crypto";
import { Duplex } from "node:stream";
import type { ITLSEngine, TLSConnectOptions, TLSConnectionInfo, TLSSocket } from "../types.js";
import type { BrowserProfile } from "../../fingerprints/types.js";
import { NLcURLError, TLSError } from "../../core/errors.js";
import { performHandshake, type HandshakeResult } from "./handshake.js";
import { wrapEncryptedRecord, unwrapEncryptedRecord, readRecord, writeRecord, type AEADAlgorithm, type TLSRecord } from "./record-layer.js";
import { RecordType, ProtocolVersion, HandshakeType, ExtensionType } from "../constants.js";
import { DEFAULT_PROFILE } from "../../fingerprints/database.js";
import { alpnData } from "../../fingerprints/extensions.js";
import { selectECHConfig } from "../ech.js";
import { hkdfExpandLabel, hashLength, keyIVLengths, deriveResumptionMasterSecret, derivePSK, type HashAlgorithm } from "./key-schedule.js";

const AEAD_TAG_SIZE = 16;

/** Most bytes of plaintext that one TLS record can carry (RFC 8446 section 5.1). */
const MAX_RECORD_PLAINTEXT = 16384;

class StealthTLSStream extends Duplex {
  private readonly rawSocket: net.Socket;
  private readonly aead: AEADAlgorithm;
  private clientKey: Buffer;
  private clientIV: Buffer;
  private serverKey: Buffer;
  private serverIV: Buffer;
  private readonly isTLS12: boolean;
  private clientSeq: bigint = 0n;
  private serverSeq: bigint = 0n;
  private readBuffer: Buffer = Buffer.alloc(0);
  private destroyed_ = false;
  private serverTrafficSecret: Buffer | undefined;
  private clientTrafficSecret: Buffer | undefined;
  private readonly hashAlgorithm: HashAlgorithm | undefined;
  private readonly cipherName: string;
  private readonly resumptionMasterSecret: Buffer | undefined;
  /** Callback for session tickets received from server. */
  onSessionTicket?: (ticket: Buffer, lifetimeMs: number, alpn: string | null) => void;

  readonly connectionInfo: TLSConnectionInfo;

  /** Inject data left over from the handshake reader. */
  injectTrailingData(data: Buffer): void {
    this.readBuffer = Buffer.concat([data, this.readBuffer]);
    this.processReadBuffer();
  }

  constructor(rawSocket: net.Socket, handshake: HandshakeResult) {
    super({ allowHalfOpen: false });
    this.rawSocket = rawSocket;
    this.aead = handshake.aead;
    this.clientKey = handshake.clientKey;
    this.clientIV = handshake.clientIV;
    this.serverKey = handshake.serverKey;
    this.serverIV = handshake.serverIV;
    this.isTLS12 = handshake.version === "TLSv1.2";
    this.clientSeq = handshake.clientSeqStart ?? 0n;
    this.serverSeq = handshake.serverSeqStart ?? 0n;
    this.serverTrafficSecret = handshake.serverTrafficSecret;
    this.clientTrafficSecret = handshake.clientTrafficSecret;
    this.hashAlgorithm = handshake.hashAlgorithm;
    this.cipherName = handshake.cipher;

    if (handshake.masterSecret && handshake.clientFinishedHash && handshake.hashAlgorithm) {
      this.resumptionMasterSecret = deriveResumptionMasterSecret(handshake.hashAlgorithm, handshake.masterSecret, handshake.clientFinishedHash);
    }

    this.connectionInfo = {
      version: handshake.version,
      alpnProtocol: handshake.alpnProtocol,
      cipher: handshake.cipher,
    };

    this.on("error", () => {});

    rawSocket.on("data", (chunk: Buffer) => {
      this.handleRawData(chunk);
    });
    rawSocket.on("error", (err) => this.destroy(err));
    rawSocket.once("close", () => {
      if (!this.destroyed_) this.push(null);
    });
  }

  override _read(): void {}

  override _write(chunk: Buffer, _encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
    try {
      const records: Buffer[] = [];
      let offset = 0;
      do {
        const plaintext = chunk.subarray(offset, offset + MAX_RECORD_PLAINTEXT);
        records.push(this.isTLS12 ? this.tls12EncryptRecord(RecordType.APPLICATION_DATA, plaintext) : wrapEncryptedRecord(this.aead, this.clientKey, this.clientIV, this.clientSeq++, RecordType.APPLICATION_DATA, plaintext));
        offset += MAX_RECORD_PLAINTEXT;
      } while (offset < chunk.length);
      this.rawSocket.write(Buffer.concat(records), callback);
    } catch (err) {
      callback(err instanceof Error ? err : new Error(String(err)));
    }
  }

  override _destroy(err: Error | null, callback: (error: Error | null) => void): void {
    this.destroyed_ = true;
    this.rawSocket.destroy();
    callback(err);
  }

  destroyTLS(): void {
    this.destroy();
  }

  private tls12EncryptRecord(contentType: number, plaintext: Buffer): Buffer {
    const isChaCha = this.aead === "chacha20-poly1305";
    let nonce: Buffer;
    let prefix: Buffer;

    if (isChaCha) {
      nonce = Buffer.from(this.clientIV);
      const seqBuf = Buffer.alloc(8);
      seqBuf.writeBigUInt64BE(this.clientSeq);
      for (let i = 0; i < 8; i++) nonce[nonce.length - 8 + i]! ^= seqBuf[i]!;
      prefix = Buffer.alloc(0);
    } else {
      const explicitNonce = Buffer.alloc(8);
      explicitNonce.writeBigUInt64BE(this.clientSeq);
      nonce = Buffer.concat([this.clientIV, explicitNonce]);
      prefix = explicitNonce;
    }

    const aad = Buffer.alloc(13);
    aad.writeBigUInt64BE(this.clientSeq, 0);
    aad[8] = contentType;
    aad.writeUInt16BE(ProtocolVersion.TLS_1_2, 9);
    aad.writeUInt16BE(plaintext.length, 11);

    const cipher = createCipheriv(this.aead as CipherGCMTypes, this.clientKey, nonce, { authTagLength: AEAD_TAG_SIZE });
    cipher.setAAD(aad);
    const enc = cipher.update(plaintext);
    const final = cipher.final();
    const tag = cipher.getAuthTag();
    const payload = Buffer.concat([prefix, enc, final, tag]);

    this.clientSeq++;
    return writeRecord(contentType, ProtocolVersion.TLS_1_2, payload);
  }

  private tls12DecryptRecord(record: TLSRecord): Buffer {
    const isChaCha = this.aead === "chacha20-poly1305";
    let nonce: Buffer;
    let encData: Buffer;

    if (isChaCha) {
      nonce = Buffer.from(this.serverIV);
      const seqBuf = Buffer.alloc(8);
      seqBuf.writeBigUInt64BE(this.serverSeq);
      for (let i = 0; i < 8; i++) nonce[nonce.length - 8 + i]! ^= seqBuf[i]!;
      encData = record.fragment;
    } else {
      if (record.fragment.length < 8 + AEAD_TAG_SIZE) throw new TLSError("TLS 1.2 record too short");
      const explicitNonce = record.fragment.subarray(0, 8);
      nonce = Buffer.concat([this.serverIV, explicitNonce]);
      encData = record.fragment.subarray(8);
    }

    if (encData.length < AEAD_TAG_SIZE) throw new TLSError("TLS 1.2 record too short for tag");
    const encryptedData = encData.subarray(0, encData.length - AEAD_TAG_SIZE);
    const tag = encData.subarray(encData.length - AEAD_TAG_SIZE);

    const aad = Buffer.alloc(13);
    aad.writeBigUInt64BE(this.serverSeq, 0);
    aad[8] = record.type;
    aad.writeUInt16BE(ProtocolVersion.TLS_1_2, 9);
    aad.writeUInt16BE(encryptedData.length, 11);

    const decipher = createDecipheriv(this.aead as CipherGCMTypes, this.serverKey, nonce, { authTagLength: AEAD_TAG_SIZE });
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    try {
      const decrypted = decipher.update(encryptedData);
      const final = decipher.final();
      this.serverSeq++;
      return Buffer.concat([decrypted, final]);
    } catch {
      throw new TLSError("TLS 1.2 AEAD decryption failed");
    }
  }

  private handleRawData(chunk: Buffer): void {
    this.readBuffer = Buffer.concat([this.readBuffer, chunk]);
    this.processReadBuffer();
  }

  private processReadBuffer(): void {
    while (true) {
      const result = readRecord(this.readBuffer, 0);
      if (!result) break;

      this.readBuffer = this.readBuffer.subarray(result.bytesRead);
      const { record } = result;

      if (this.isTLS12) {
        this.processRecordTLS12(record);
      } else {
        this.processRecordTLS13(record);
      }
    }
  }

  private processRecordTLS12(record: TLSRecord): void {
    if (record.type !== RecordType.APPLICATION_DATA && record.type !== RecordType.ALERT) return;

    try {
      const plaintext = this.tls12DecryptRecord(record);

      if (record.type === RecordType.APPLICATION_DATA) {
        this.push(plaintext);
      } else {
        const level = plaintext[0];
        const desc = plaintext[1];
        if (desc === 0) {
          this.push(null);
        } else {
          this.destroy(new TLSError(`TLS alert: level=${level} desc=${desc}`, desc));
        }
      }
    } catch (err) {
      this.destroy(err instanceof Error ? err : new Error(String(err)));
    }
  }

  private processRecordTLS13(record: TLSRecord): void {
    if (record.type === RecordType.APPLICATION_DATA) {
      try {
        const decrypted = unwrapEncryptedRecord(this.aead, this.serverKey, this.serverIV, this.serverSeq++, record);

        if (decrypted.contentType === RecordType.APPLICATION_DATA) {
          this.push(decrypted.plaintext);
        } else if (decrypted.contentType === RecordType.HANDSHAKE) {
          this.handlePostHandshakeMessage(decrypted.plaintext);
        } else if (decrypted.contentType === RecordType.ALERT) {
          const level = decrypted.plaintext[0];
          const desc = decrypted.plaintext[1];
          if (desc === 0) {
            this.push(null);
          } else {
            this.destroy(new TLSError(`TLS alert: level=${level} desc=${desc}`, desc));
          }
        }
      } catch (err) {
        this.destroy(err instanceof Error ? err : new Error(String(err)));
        return;
      }
    } else if (record.type === RecordType.ALERT) {
      const desc = record.fragment.length >= 2 ? record.fragment[1] : 0;
      if (desc === 0) {
        this.push(null);
      } else {
        this.destroy(new TLSError(`Unencrypted alert: desc=${desc}`, desc));
      }
    }
  }

  /** Handle KeyUpdate and other post-handshake messages (RFC 8446 §4.6.3). */
  private handlePostHandshakeMessage(plaintext: Buffer): void {
    if (plaintext.length < 4) return;
    const msgType = plaintext[0]!;
    if (msgType === HandshakeType.KEY_UPDATE && this.hashAlgorithm && this.serverTrafficSecret) {
      const requestUpdate = plaintext.length >= 5 ? plaintext[4] : 0;
      const { keyLen, ivLen } = keyIVLengths(this.cipherName);

      const newServerSecret = hkdfExpandLabel(this.hashAlgorithm, this.serverTrafficSecret, "traffic upd", Buffer.alloc(0), hashLength(this.hashAlgorithm));
      this.serverTrafficSecret = newServerSecret;
      this.serverKey = hkdfExpandLabel(this.hashAlgorithm, newServerSecret, "key", Buffer.alloc(0), keyLen);
      this.serverIV = hkdfExpandLabel(this.hashAlgorithm, newServerSecret, "iv", Buffer.alloc(0), ivLen);
      this.serverSeq = 0n;

      if (requestUpdate === 1 && this.clientTrafficSecret) {
        const kuMsg = Buffer.from([HandshakeType.KEY_UPDATE, 0, 0, 1, 0]);
        const encrypted = wrapEncryptedRecord(this.aead, this.clientKey, this.clientIV, this.clientSeq++, RecordType.HANDSHAKE, kuMsg);
        this.rawSocket.write(encrypted);

        const newClientSecret = hkdfExpandLabel(this.hashAlgorithm, this.clientTrafficSecret, "traffic upd", Buffer.alloc(0), hashLength(this.hashAlgorithm));
        this.clientTrafficSecret = newClientSecret;
        this.clientKey = hkdfExpandLabel(this.hashAlgorithm, newClientSecret, "key", Buffer.alloc(0), keyLen);
        this.clientIV = hkdfExpandLabel(this.hashAlgorithm, newClientSecret, "iv", Buffer.alloc(0), ivLen);
        this.clientSeq = 0n;
      }
    }

    if (msgType === HandshakeType.NEW_SESSION_TICKET && this.hashAlgorithm && this.resumptionMasterSecret) {
      if (plaintext.length < 4 + 12) return;
      let offset = 4;
      const lifetime = plaintext.readUInt32BE(offset);
      offset += 4;
      offset += 4;
      const nonceLen = plaintext[offset]!;
      offset += 1;
      if (offset + nonceLen > plaintext.length) return;
      const ticketNonce = plaintext.subarray(offset, offset + nonceLen);
      offset += nonceLen;
      if (offset + 2 > plaintext.length) return;
      const ticketLen = plaintext.readUInt16BE(offset);
      offset += 2;
      if (offset + ticketLen > plaintext.length) return;
      const ticket = Buffer.from(plaintext.subarray(offset, offset + ticketLen));

      const psk = derivePSK(this.hashAlgorithm, this.resumptionMasterSecret, ticketNonce);

      const serialized = Buffer.alloc(4 + ticket.length + 4 + psk.length);
      serialized.writeUInt32BE(ticket.length, 0);
      ticket.copy(serialized, 4);
      serialized.writeUInt32BE(psk.length, 4 + ticket.length);
      psk.copy(serialized, 4 + ticket.length + 4);

      if (this.onSessionTicket) {
        this.onSessionTicket(serialized, lifetime * 1000, this.connectionInfo.alpnProtocol);
      }
    }
  }
}

import { TLSSessionCache } from "../session-cache.js";

/**
 * Refuse certificate revocation lists, because the stealth engine cannot check them.
 *
 * @param {TLSConnectOptions["crl"]} crl - Revocation lists of the caller.
 * @throws {NLcURLError} If there is a list.
 */
export function refuseRevocationLists(crl: TLSConnectOptions["crl"]): void {
  if (crl !== undefined) throw new NLcURLError("Stealth TLS does not support certificate revocation lists", "ERR_VALIDATION");
}

/** TLS engine that performs a custom handshake for browser fingerprint impersonation. */
export class StealthTLSEngine implements ITLSEngine {
  private readonly sessionCache: TLSSessionCache;

  constructor(sessionCache?: TLSSessionCache) {
    this.sessionCache = sessionCache ?? new TLSSessionCache();
  }

  /** Return the session ticket cache used by this engine. */
  getSessionCache(): TLSSessionCache {
    return this.sessionCache;
  }

  /**
   * Connect to a remote host using the stealth TLS implementation.
   *
   * @param {TLSConnectOptions} options - TLS connection options.
   * @param {BrowserProfile} [profile] - Browser profile to impersonate (defaults to Chrome latest).
   * @returns {Promise<TLSSocket>} Connected TLS socket with fingerprint-accurate handshake.
   */
  async connect(options: TLSConnectOptions, profile?: BrowserProfile): Promise<TLSSocket> {
    try {
      refuseRevocationLists(options.crl);
    } catch (err) {
      options.socket?.destroy();
      throw err;
    }

    const effectiveProfile = withAlpn(profile ?? DEFAULT_PROFILE, options.alpnProtocols);
    const hostname = options.servername ?? options.host;

    const rawSocket = options.socket ? options.socket : await tcpConnect(options.host, options.port, options.timeout, options.signal);

    try {
      const echParams = options.echConfigList ? (selectECHConfig(options.echConfigList) ?? undefined) : undefined;
      const handshake = await limitHandshake(performHandshake(rawSocket, effectiveProfile, hostname, options.insecure ?? false, options.pinnedPublicKey, echParams), options.timeout ?? 30_000, options.signal);

      const stream = new StealthTLSStream(rawSocket, handshake);

      if (handshake.trailingData && handshake.trailingData.length > 0) {
        stream.injectTrailingData(handshake.trailingData);
        if (stream.errored) throw stream.errored;
      }

      const origin = `${hostname}:${options.port}`;
      stream.onSessionTicket = (ticket, lifetimeMs, alpn) => {
        this.sessionCache.set(origin, ticket, lifetimeMs, alpn ?? undefined);
      };

      return stream as unknown as TLSSocket;
    } catch (err) {
      rawSocket.destroy();
      throw err;
    }
  }
}

/** Settle like the handshake, but reject when the time limit passes or the signal aborts. The caller destroys the socket. */
function limitHandshake(handshake: Promise<HandshakeResult>, timeoutMs: number, signal: AbortSignal | undefined): Promise<HandshakeResult> {
  return new Promise((resolve, reject) => {
    const timer = timeoutMs > 0 ? setTimeout(() => reject(new TLSError("TLS handshake timed out")), timeoutMs) : undefined;
    const onAbort = () => reject(new TLSError("TLS connection aborted"));
    if (signal?.aborted) onAbort();
    signal?.addEventListener("abort", onAbort, { once: true });
    void handshake.then(resolve, reject).finally(() => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    });
  });
}

/** Return the profile with another ALPN list. The same list returns the profile itself, so its fingerprint does not change. */
function withAlpn(profile: BrowserProfile, protocols: string[] | undefined): BrowserProfile {
  if (!protocols || protocols.join() === profile.tls.alpnProtocols.join()) return profile;

  const extensions = profile.tls.extensions.filter(({ type }) => protocols.includes("h2") || (type !== ExtensionType.APPLICATION_SETTINGS && type !== ExtensionType.APPLICATION_SETTINGS_OLD)).map((extension) => (extension.type === ExtensionType.APPLICATION_LAYER_PROTOCOL_NEGOTIATION ? { ...extension, data: () => alpnData(protocols) } : extension));
  return { ...profile, tls: { ...profile.tls, alpnProtocols: protocols, extensions } };
}

function tcpConnect(host: string, port: number, timeout?: number, signal?: AbortSignal): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const socket = net.createConnection({ host, port });

    const timeoutMs = timeout ?? 30_000;
    let timer: ReturnType<typeof setTimeout> | undefined;

    if (timeoutMs > 0) {
      timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          socket.destroy();
          reject(new TLSError("TCP connection timed out"));
        }
      }, timeoutMs);
    }

    if (signal) {
      const onAbort = () => {
        if (!settled) {
          settled = true;
          if (timer) clearTimeout(timer);
          socket.destroy();
          reject(new TLSError("Connection aborted"));
        }
      };
      if (signal.aborted) {
        socket.destroy();
        reject(new TLSError("Connection aborted"));
        return;
      }
      signal.addEventListener("abort", onAbort, { once: true });

      const cleanup = () => {
        signal.removeEventListener("abort", onAbort);
      };

      socket.once("connect", () => {
        if (!settled) {
          settled = true;
          if (timer) clearTimeout(timer);
          cleanup();
          resolve(socket);
        }
      });

      socket.once("error", (err) => {
        if (!settled) {
          settled = true;
          if (timer) clearTimeout(timer);
          cleanup();
          const e = err as NodeJS.ErrnoException & { reason?: string };
          const message = err.message || [e.code, e.reason].filter(Boolean).join(": ") || "TCP connection failed";
          reject(new TLSError(message));
        }
      });
    } else {
      socket.once("connect", () => {
        if (!settled) {
          settled = true;
          if (timer) clearTimeout(timer);
          resolve(socket);
        }
      });

      socket.once("error", (err) => {
        if (!settled) {
          settled = true;
          if (timer) clearTimeout(timer);
          const e = err as NodeJS.ErrnoException & { reason?: string };
          const message = err.message || [e.code, e.reason].filter(Boolean).join(": ") || "TCP connection failed";
          reject(new TLSError(message));
        }
      });
    }
  });
}
