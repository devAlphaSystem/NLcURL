import { X509Certificate } from "node:crypto";
import * as tls from "node:tls";
import { Duplex } from "node:stream";
import type { ITLSEngine, TLSConnectOptions, TLSConnectionInfo, TLSSocket } from "./types.js";
import type { BrowserProfile } from "../fingerprints/types.js";
import { AlertDescription, CipherSuite, NamedGroup, SignatureScheme } from "./constants.js";
import { TLSError } from "../core/errors.js";
import { TLSSessionCache } from "./session-cache.js";
import { verifyPinnedPublicKey } from "./pin-verification.js";
import { getKeylogFile, writeKeylogLine } from "./keylog.js";
import { hashKey, profileKeyPart, tlsKeyParts } from "../utils/connection-key.js";
import { bareHost, certificateHost, sniName } from "../utils/url.js";

const CIPHER_NAME: ReadonlyMap<number, string> = new Map([
  [CipherSuite.TLS_AES_128_GCM_SHA256, "TLS_AES_128_GCM_SHA256"],
  [CipherSuite.TLS_AES_256_GCM_SHA384, "TLS_AES_256_GCM_SHA384"],
  [CipherSuite.TLS_CHACHA20_POLY1305_SHA256, "TLS_CHACHA20_POLY1305_SHA256"],
  [CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, "ECDHE-ECDSA-AES128-GCM-SHA256"],
  [CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "ECDHE-RSA-AES128-GCM-SHA256"],
  [CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, "ECDHE-ECDSA-AES256-GCM-SHA384"],
  [CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, "ECDHE-RSA-AES256-GCM-SHA384"],
  [CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, "ECDHE-ECDSA-CHACHA20-POLY1305"],
  [CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, "ECDHE-RSA-CHACHA20-POLY1305"],
  [CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, "ECDHE-RSA-AES128-SHA"],
  [CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, "ECDHE-RSA-AES256-SHA"],
  [CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256, "AES128-GCM-SHA256"],
  [CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384, "AES256-GCM-SHA384"],
  [CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA, "AES128-SHA"],
  [CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA, "AES256-SHA"],
  [CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, "ECDHE-ECDSA-AES256-SHA"],
  [CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, "ECDHE-ECDSA-AES128-SHA"],
  [CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA, "AES256-SHA"],
  [CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA, "AES128-SHA"],
]);

const GROUP_NAME: ReadonlyMap<number, string> = new Map([
  [NamedGroup.X25519, "X25519"],
  [NamedGroup.SECP256R1, "P-256"],
  [NamedGroup.SECP384R1, "P-384"],
  [NamedGroup.SECP521R1, "P-521"],
  [NamedGroup.X448, "X448"],
  [NamedGroup.FFDHE2048, "ffdhe2048"],
  [NamedGroup.FFDHE3072, "ffdhe3072"],
]);

const SIGALG_NAME: ReadonlyMap<number, string> = new Map([
  [SignatureScheme.ECDSA_SECP256R1_SHA256, "ecdsa_secp256r1_sha256"],
  [SignatureScheme.ECDSA_SECP384R1_SHA384, "ecdsa_secp384r1_sha384"],
  [SignatureScheme.ECDSA_SECP521R1_SHA512, "ecdsa_secp521r1_sha512"],
  [SignatureScheme.RSA_PSS_RSAE_SHA256, "rsa_pss_rsae_sha256"],
  [SignatureScheme.RSA_PSS_RSAE_SHA384, "rsa_pss_rsae_sha384"],
  [SignatureScheme.RSA_PSS_RSAE_SHA512, "rsa_pss_rsae_sha512"],
  [SignatureScheme.RSA_PKCS1_SHA256, "rsa_pkcs1_sha256"],
  [SignatureScheme.RSA_PKCS1_SHA384, "rsa_pkcs1_sha384"],
  [SignatureScheme.RSA_PKCS1_SHA512, "rsa_pkcs1_sha512"],
  [SignatureScheme.RSA_PSS_PSS_SHA256, "rsa_pss_pss_sha256"],
  [SignatureScheme.RSA_PSS_PSS_SHA384, "rsa_pss_pss_sha384"],
  [SignatureScheme.RSA_PSS_PSS_SHA512, "rsa_pss_pss_sha512"],
]);

function buildCipherString(suites: number[]): { ciphers: string; ciphersuites: string } {
  const tls13: string[] = [];
  const tls12: string[] = [];
  for (const s of suites) {
    const name = CIPHER_NAME.get(s);
    if (!name) continue;
    if (name.startsWith("TLS_")) {
      tls13.push(name);
    } else {
      tls12.push(name);
    }
  }
  return {
    ciphers: tls12.join(":"),
    ciphersuites: tls13.join(":"),
  };
}

function buildEcdhCurve(groups: number[]): string {
  return groups
    .map((g) => GROUP_NAME.get(g))
    .filter((n): n is string => n !== undefined)
    .join(":");
}

function buildSigalgs(algs: number[]): string {
  return algs
    .map((a) => SIGALG_NAME.get(a))
    .filter((n): n is string => n !== undefined)
    .join(":");
}

/** Return the key of a session ticket. A ticket is only offered to the same server with the same security and identity options. */
function ticketKey(options: TLSConnectOptions, serverName: string, profile: BrowserProfile | undefined): string {
  return `node:${hashKey([options.transportKey, options.host, options.port, serverName, options.family, options.alpnProtocols, profileKeyPart(profile), options.insecure ?? false, ...tlsKeyParts(options)])}`;
}

/**
 * Check the pins of a connection. For a resumed session, also check the host name, because Node.js does not.
 *
 * @param {tls.TLSSocket} socket - Socket after its handshake.
 * @param {Buffer | undefined} leaf - Leaf certificate of the server in DER format.
 * @param {TLSConnectOptions} options - Options of the connection.
 * @param {string} serverName - Name or address that the certificate must contain.
 * @throws {TLSError} If a check fails or the certificate is missing.
 */
function verifyPeer(socket: tls.TLSSocket, leaf: Buffer | undefined, options: TLSConnectOptions, serverName: string): void {
  const checkIdentity = !options.insecure && socket.isSessionReused();
  const checkPins = options.pinnedPublicKey !== undefined && options.pinnedPublicKey.length > 0;
  if (!checkIdentity && !checkPins) return;
  if (!leaf) throw new TLSError("TLS peer certificate unavailable for verification");

  if (checkIdentity) {
    if (!socket.authorized) throw new TLSError(String(socket.authorizationError ?? "TLS peer certificate is not trusted"));
    const mismatch = tls.checkServerIdentity(serverName, new X509Certificate(leaf).toLegacyObject());
    if (mismatch) throw new TLSError(mismatch.message);
  }
  if (checkPins) verifyPinnedPublicKey(leaf, options.pinnedPublicKey!);
}

/** TLS engine backed by Node.js native `tls` module. */
export class NodeTLSEngine implements ITLSEngine {
  private readonly sessionCache: TLSSessionCache;

  /**
   * Create a Node.js TLS engine.
   *
   * @param {TLSSessionCache} [sessionCache] - Optional session ticket cache for resumption.
   */
  constructor(sessionCache?: TLSSessionCache) {
    this.sessionCache = sessionCache ?? new TLSSessionCache();
  }

  /** Return the session ticket cache used by this engine. */
  getSessionCache(): TLSSessionCache {
    return this.sessionCache;
  }

  /**
   * Connect to a remote host over TLS using Node.js built-in facilities.
   *
   * @param {TLSConnectOptions} options - TLS connection options.
   * @param {BrowserProfile} [profile] - Optional browser profile for cipher and curve ordering.
   * @returns {Promise<TLSSocket>} Connected TLS socket.
   */
  async connect(options: TLSConnectOptions, profile?: BrowserProfile): Promise<TLSSocket> {
    return new Promise<TLSSocket>((resolve, reject) => {
      const serverName = certificateHost(options.servername ?? options.host);
      const tlsOpts: tls.ConnectionOptions = {
        host: bareHost(options.host),
        port: options.port,
        servername: sniName(serverName),
        checkServerIdentity: (_host, peer) => tls.checkServerIdentity(serverName, peer),
        rejectUnauthorized: !options.insecure,
        ALPNProtocols: options.alpnProtocols,
        minVersion: "TLSv1.2",
        maxVersion: "TLSv1.3",
      };

      if (options.family !== undefined) {
        (tlsOpts as Record<string, unknown>)["family"] = options.family;
      }

      if (options.cert) {
        tlsOpts.cert = options.cert;
      }
      if (options.key) {
        tlsOpts.key = options.key;
      }
      if (options.passphrase) {
        tlsOpts.passphrase = options.passphrase;
      }
      if (options.pfx) {
        tlsOpts.pfx = options.pfx;
      }

      if (options.ca) {
        tlsOpts.ca = options.ca;
      }

      if (options.crl) {
        tlsOpts.crl = options.crl;
      }

      if (profile) {
        const { ciphers, ciphersuites } = buildCipherString(profile.tls.cipherSuites);
        tlsOpts.ciphers = ciphers;
        (tlsOpts as Record<string, unknown>)["cipherSuites"] = ciphersuites;
        tlsOpts.ecdhCurve = buildEcdhCurve(profile.tls.supportedGroups);
        tlsOpts.sigalgs = buildSigalgs(profile.tls.signatureAlgorithms);
        tlsOpts.ALPNProtocols = options.alpnProtocols ?? profile.tls.alpnProtocols;
      }

      if (options.socket) {
        tlsOpts.socket = options.socket;
      }

      if (getKeylogFile()) {
        (tlsOpts as Record<string, unknown>)["enableTrace"] = false;
      }

      const key = ticketKey(options, serverName, profile);
      const cached = this.sessionCache.get(key);
      if (cached?.peerCertificate) {
        tlsOpts.session = cached.ticket;
      }

      const timeoutMs = options.timeout ?? 30_000;

      let socket: tls.TLSSocket;
      try {
        socket = tls.connect(tlsOpts);
      } catch (err) {
        options.socket?.destroy();
        throw err;
      }

      if (getKeylogFile()) {
        socket.on("keylog", (line: Buffer) => {
          writeKeylogLine(line.toString("ascii").trimEnd());
        });
      }

      let settled = false;
      let timer: ReturnType<typeof setTimeout> | undefined;

      if (timeoutMs > 0) {
        timer = setTimeout(() => {
          if (!settled) {
            settled = true;
            options.signal?.removeEventListener("abort", onAbort);
            socket.destroy();
            reject(new TLSError("TLS handshake timed out"));
          }
        }, timeoutMs);
      }

      const onAbort = () => {
        if (!settled) {
          settled = true;
          if (timer) clearTimeout(timer);
          socket.destroy();
          reject(new TLSError("TLS connection aborted"));
        }
      };
      if (options.signal) {
        if (options.signal.aborted) {
          onAbort();
          return;
        }
        options.signal.addEventListener("abort", onAbort, { once: true });
      }

      socket.once("secureConnect", () => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        options.signal?.removeEventListener("abort", onAbort);

        const leaf: Buffer | undefined = socket.getPeerCertificate()?.raw ?? (socket.isSessionReused() ? cached?.peerCertificate : undefined);
        try {
          verifyPeer(socket, leaf, options, serverName);
        } catch (err) {
          this.sessionCache.delete(key);
          socket.destroy();
          reject(err instanceof TLSError ? err : new TLSError(err instanceof Error ? err.message : String(err)));
          return;
        }

        const cipher = socket.getCipher();
        const proto = socket.getProtocol();

        const connectionInfo: TLSConnectionInfo = {
          version: proto ?? "unknown",
          alpnProtocol: socket.alpnProtocol || null,
          cipher: cipher?.name ?? "unknown",
          resumed: socket.isSessionReused(),
        };

        socket.on("session", (session: Buffer) => {
          this.sessionCache.set(key, session, undefined, socket.alpnProtocol || undefined, leaf);
        });

        const tlsSocket: TLSSocket = Object.assign(socket as unknown as Duplex, {
          connectionInfo,
          destroyTLS(): void {
            socket.destroy();
          },
          getChannelBinding(type: "tls-server-end-point"): Buffer | null {
            if (type !== "tls-server-end-point") return null;
            try {
              const peerCert = socket.getPeerCertificate(true);
              if (!peerCert || !peerCert.raw) return null;
              const crypto = require("node:crypto");
              const fingerprint = peerCert.fingerprint256;
              if (fingerprint) {
                return Buffer.from(fingerprint.replace(/:/g, ""), "hex");
              }
              return crypto.createHash("sha256").update(peerCert.raw).digest();
            } catch {
              return null;
            }
          },
        }) as TLSSocket;

        resolve(tlsSocket);
      });

      socket.once("error", (err: Error) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        options.signal?.removeEventListener("abort", onAbort);
        const e = err as NodeJS.ErrnoException & { reason?: string };
        const message = err.message || [e.code, e.reason].filter(Boolean).join(": ") || "TLS handshake failed";
        const alertCode = message.includes(`SSL alert number ${AlertDescription.NO_APPLICATION_PROTOCOL}`) ? AlertDescription.NO_APPLICATION_PROTOCOL : undefined;
        reject(new TLSError(message, alertCode));
      });
    });
  }
}
