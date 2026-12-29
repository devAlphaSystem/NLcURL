import type { Duplex } from "node:stream";
import type { BrowserProfile } from "../fingerprints/types.js";
import type { ITLSEngine, TLSSocket, TLSConnectOptions, TLSOptions } from "../tls/types.js";
import { NodeTLSEngine } from "../tls/node-engine.js";
import { refuseRevocationLists, StealthTLSEngine } from "../tls/stealth/engine.js";
import { TLSSessionCache } from "../tls/session-cache.js";
import { bareHost, certificateHost, originOf, writtenPort } from "../utils/url.js";
import { transportKey } from "../utils/connection-key.js";
import { supportsZstd, sanitizeAcceptEncoding } from "../utils/encoding.js";
import { happyEyeballsConnect } from "../utils/happy-eyeballs.js";
import { ConnectionPool, sessionClosed, type PoolOptions } from "./pool.js";
import { shortenTimeout } from "./body-stream.js";
import { sendH1Request, sendH1StreamingRequest } from "./h1/client.js";
import { UnprocessedStreamError } from "./h2/client.js";
import type { NLcURLRequest, RequestTimings } from "../core/request.js";
import { NLcURLResponse } from "../core/response.js";
import { AbortError, NLcURLError, ProtocolError, TLSError } from "../core/errors.js";
import { AlertDescription } from "../tls/constants.js";
import { httpProxyConnect } from "../proxy/http-proxy.js";
import { socksConnect } from "../proxy/socks.js";
import { AltSvcStore } from "./alt-svc.js";
import { HTTPSRRResolver } from "../dns/https-rr.js";
import { DoHResolver } from "../dns/doh-resolver.js";
import type { DNSConfig } from "../dns/types.js";
import type { ECHOptions } from "../tls/ech.js";

/** Options controlling protocol negotiation behavior. */
export interface NegotiatorOptions {
  /** Whether to use stealth TLS fingerprinting. */
  stealth?: boolean;
  /** Browser profile to impersonate. */
  profile?: BrowserProfile;
  /** Whether to skip TLS certificate verification. */
  insecure?: boolean;
  /** Connection pool options. */
  pool?: PoolOptions;
  /** TLS engine options. */
  tls?: TLSOptions;
  /** DNS resolver configuration. */
  dns?: DNSConfig;
  /** Encrypted Client Hello options. */
  ech?: ECHOptions;
  /** Whether to use Alt-Svc for protocol upgrades. */
  altSvc?: boolean;
}

/** Status codes that the session follows when the response has a Location header. */
export const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);

/** Methods that may be sent again when the server may have processed the request already (RFC 9110 section 9.2.2). */
const IDEMPOTENT_METHODS: ReadonlySet<string> = new Set(["GET", "HEAD", "OPTIONS", "PUT", "DELETE", "QUERY"]);

/** HTTP protocol negotiator managing TLS, connection pooling, and ALPN selection. */
export class ProtocolNegotiator {
  private readonly standardEngine: NodeTLSEngine;
  private readonly stealthEngine: StealthTLSEngine;
  private readonly pool: ConnectionPool;
  /** Connections that are opening. */
  private readonly attempts = new Set<AbortController>();
  private readonly sessionCache: TLSSessionCache;
  /** Alt-Svc store tracking alternative service advertisements. */
  readonly altSvcStore: AltSvcStore;
  private httpsRRResolver: HTTPSRRResolver | null = null;
  private dohResolver: DoHResolver | null = null;

  /**
   * Create a new protocol negotiator.
   *
   * @param {PoolOptions} [poolOptions] - Connection pool configuration.
   * @param {DNSConfig} [dnsConfig] - DNS resolver configuration.
   */
  constructor(poolOptions?: PoolOptions, dnsConfig?: DNSConfig) {
    this.sessionCache = new TLSSessionCache();
    this.standardEngine = new NodeTLSEngine(this.sessionCache);
    this.stealthEngine = new StealthTLSEngine(this.sessionCache);
    this.pool = new ConnectionPool(poolOptions);
    this.altSvcStore = new AltSvcStore();

    if (dnsConfig?.doh) {
      this.dohResolver = new DoHResolver(dnsConfig.doh);
      this.httpsRRResolver = new HTTPSRRResolver(dnsConfig.doh);
    } else if (dnsConfig?.httpsRR !== false) {
      this.httpsRRResolver = new HTTPSRRResolver();
    }
  }

  /**
   * Send an HTTP request, negotiating the protocol automatically.
   *
   * @param {NLcURLRequest} request - Request to send.
   * @param {NegotiatorOptions} [options] - Negotiation options.
   * @returns {Promise<NLcURLResponse>} HTTP response.
   */
  async send(request: NLcURLRequest, options: NegotiatorOptions = {}): Promise<NLcURLResponse> {
    return this._send(request, options, false);
  }

  private async _send(request: NLcURLRequest, options: NegotiatorOptions, isRetry: boolean): Promise<NLcURLResponse> {
    const url = new URL(request.url);
    const origin = originOf(url.toString());
    const timings: Partial<RequestTimings> = {};

    const useAltSvc = options.altSvc !== false;
    const stealth = request.stealth ?? options.stealth;
    if (url.protocol === "https:") {
      refuseUnsupportedECH(options.ech ?? request.ech, stealth);
      if (stealth) refuseRevocationLists(options.tls?.crl);
    }
    const key = transportKey({ ...request, stealth, insecure: options.insecure, tls: options.tls, dns: options.dns, ech: options.ech ?? request.ech }, options.profile);

    const waitStart = Date.now();
    let poolEntry = await this.pool.acquire(origin, key, request);
    const waitedMs = Date.now() - waitStart;
    if (waitedMs > 0) request = { ...request, timeout: shortenTimeout(request.timeout, waitedMs) };

    if (!poolEntry) {
      const attempt = new AbortController();
      const endAttempt = () => attempt.abort();
      if (request.signal?.aborted || this.pool.isClosed) endAttempt();
      request.signal?.addEventListener("abort", endAttempt, { once: true });
      this.attempts.add(attempt);
      try {
        const connectStart = Date.now();
        const { socket, dnsTimeMs } = await this.connect(url, { ...request, signal: attempt.signal }, options, key);
        const connectEnd = Date.now();
        timings.dns = dnsTimeMs;
        timings.connect = connectEnd - connectStart;

        const alpn = socket.connectionInfo.alpnProtocol;
        const protocol = alpn === "h2" ? "h2" : "h1";
        if (request.httpVersion === "1.1" && protocol === "h2") {
          socket.destroyTLS();
          throw new ProtocolError(`HTTP/1.1 was requested, but ${url.host} does not support it`);
        }

        const defaultHeaders = sanitizeProfileHeaders(options.profile?.headers.headers ?? []);
        if (protocol === "h2") {
          poolEntry = this.pool.put(origin, key, socket, protocol, options.profile?.h2, defaultHeaders);
          poolEntry.pendingStreams = 1;

          const poolRef = poolEntry;
          const pool = this.pool;
          poolEntry.h2Client!.onClose = () => {
            pool.remove(poolRef);
          };
        } else {
          poolEntry = this.pool.put(origin, key, socket, protocol, undefined, defaultHeaders);
        }
      } catch (err) {
        throw this.pool.isClosed ? sessionClosed() : err;
      } finally {
        request.signal?.removeEventListener("abort", endAttempt);
        this.attempts.delete(attempt);
        this.pool.freePlace(origin);
      }
    }

    if (poolEntry.h2Client) poolEntry.pendingStreams--;
    if (request.signal?.aborted) {
      this.pool.release(poolEntry);
      throw new AbortError();
    }
    if (poolEntry.h2Client?.isClosed) return this._send(request, options, isRetry);

    let response: NLcURLResponse;

    if (poolEntry.protocol === "h2" && poolEntry.h2Client) {
      poolEntry.h2Client.sendPreface();
      try {
        response = request.stream ? await poolEntry.h2Client.streamRequest(request, timings) : await poolEntry.h2Client.request(request, timings);
      } catch (err) {
        if (err instanceof AbortError) throw err;
        this.pool.retire(poolEntry);
        const repeatable = err instanceof UnprocessedStreamError || IDEMPOTENT_METHODS.has(request.method ?? "GET");
        if (!isRetry && repeatable && err instanceof ProtocolError && err.errorCode === 0) {
          return this._send(request, options, true);
        }
        throw err;
      }
    } else {
      const h1Send = request.stream ? sendH1StreamingRequest : sendH1Request;
      const heldEntry = poolEntry;
      let held = true;
      const onDone = (reusable: boolean) => {
        if (!held) return;
        held = false;
        if (reusable) this.pool.release(heldEntry);
        else this.pool.remove(heldEntry);
      };
      try {
        response = await h1Send(poolEntry.socket as unknown as Duplex, request, { defaultHeaders: sanitizeProfileHeaders(options.profile?.headers.headers ?? []), onDone }, timings);
      } catch (err) {
        onDone(false);
        throw err;
      }
    }

    const connInfo = poolEntry.socket.connectionInfo;
    if (connInfo && connInfo.version) {
      response.request.tlsVersion = connInfo.version;
      response.request.tlsCipher = connInfo.cipher;
      response.request.alpnProtocol = connInfo.alpnProtocol ?? undefined;
    }

    if (useAltSvc) {
      const altSvcHeader = response.headers["alt-svc"];
      if (altSvcHeader) {
        this.altSvcStore.parseHeader(origin, altSvcHeader);
      }
    }

    return response;
  }

  /** Close all pooled connections and release resources. */
  close(): void {
    this.pool.close();
    for (const attempt of this.attempts) attempt.abort();
  }

  /**
   * Return the HTTPS resource record resolver, if configured.
   *
   * @returns {HTTPSRRResolver | null} HTTPS RR resolver instance, or `null`.
   */
  getHTTPSRRResolver(): HTTPSRRResolver | null {
    return this.httpsRRResolver;
  }

  /**
   * Return the DNS-over-HTTPS resolver, if configured.
   *
   * @returns {DoHResolver | null} DoH resolver instance, or `null`.
   */
  getDoHResolver(): DoHResolver | null {
    return this.dohResolver;
  }

  private async connect(url: URL, request: NLcURLRequest, options: NegotiatorOptions, key: string): Promise<{ socket: TLSSocket; dnsTimeMs: number }> {
    const isSecure = url.protocol === "https:";
    const useStealth = request.stealth ?? options.stealth;
    const engine: ITLSEngine = useStealth ? this.stealthEngine : this.standardEngine;

    const port = url.port ? parseInt(url.port, 10) : isSecure ? 443 : 80;

    const alpnProtocols = request.httpVersion === "1.1" ? ["http/1.1"] : (options.profile?.tls.alpnProtocols ?? ["h2", "http/1.1"]);

    const tcpTimeout = typeof request.timeout === "number" ? request.timeout : request.timeout?.connect;
    const tlsTimeout = typeof request.timeout === "number" ? request.timeout : (request.timeout?.tls ?? request.timeout?.connect);

    let echConfigList: Buffer | undefined;
    const echOpts = options.ech ?? request.ech;
    if (isSecure && useStealth && echOpts?.enabled !== false) {
      const explicit = echOpts?.echConfigList;
      if (explicit !== undefined) {
        echConfigList = typeof explicit === "string" ? Buffer.from(explicit, "base64") : explicit;
      } else if (this.httpsRRResolver && !request.proxy) {
        const httpsRR = await this.httpsRRResolver.resolve(url.hostname, request.signal).catch(() => null);
        echConfigList = httpsRR?.echConfigList;
      }
    }

    const tlsOptions: TLSConnectOptions = {
      host: url.hostname,
      port,
      servername: certificateHost(url.hostname),
      insecure: options.insecure ?? false,
      alpnProtocols,
      timeout: tlsTimeout ?? (useStealth && typeof request.timeout === "object" ? request.timeout.total : undefined),
      signal: request.signal,
      family: request.dnsFamily,
      cert: options.tls?.cert,
      key: options.tls?.key,
      passphrase: options.tls?.passphrase,
      pfx: options.tls?.pfx,
      ca: options.tls?.ca,
      crl: options.tls?.crl,
      pinnedPublicKey: options.tls?.pinnedPublicKey,
      echConfigList,
      transportKey: key,
    };

    let dnsTimeMs = 0;

    if (request.proxy) {
      const proxyUrl = new URL(request.proxy);
      const proxyAuth = request.proxyAuth ? `${request.proxyAuth[0]}:${request.proxyAuth[1]}` : undefined;
      const scheme = proxyUrl.protocol.replace(":", "");

      if (scheme === "socks5" || scheme === "socks4") {
        const tunnelSocket = await socksConnect(
          {
            host: proxyUrl.hostname,
            port: parseInt(proxyUrl.port, 10) || 1080,
            version: scheme === "socks5" ? 5 : 4,
            username: request.proxyAuth?.[0],
            password: request.proxyAuth?.[1],
            timeout: tcpTimeout,
            signal: request.signal,
            family: request.dnsFamily,
          },
          url.hostname,
          port,
        );
        tlsOptions.socket = tunnelSocket;
      } else {
        const tunnelSocket = await httpProxyConnect(
          {
            host: proxyUrl.hostname,
            port: writtenPort(request.proxy) || (scheme === "https" ? 443 : 8080),
            auth: proxyAuth,
            timeout: tcpTimeout,
            signal: request.signal,
            family: request.dnsFamily,
            secure: scheme === "https",
          },
          url.hostname,
          port,
        );
        tlsOptions.socket = tunnelSocket;
      }
    } else {
      const heb = await happyEyeballsConnect({
        host: bareHost(url.hostname),
        port,
        family: request.dnsFamily,
        timeout: tcpTimeout,
        signal: request.signal,
        blockPrivateIPs: request.blockPrivateIPs,
      });
      dnsTimeMs = heb.dnsTimeMs;
      tlsOptions.socket = heb.socket;
    }

    if (!isSecure) {
      const rawSocket = tlsOptions.socket!;
      const shim = rawSocket as unknown as TLSSocket;
      shim.connectionInfo = { version: "", alpnProtocol: null, cipher: "" };
      shim.destroyTLS = () => void rawSocket.destroy();
      return { socket: shim, dnsTimeMs };
    }

    try {
      const socket = await engine.connect(tlsOptions, options.profile);
      return { socket, dnsTimeMs };
    } catch (err) {
      if (request.httpVersion === "1.1" && err instanceof TLSError && err.alertCode === AlertDescription.NO_APPLICATION_PROTOCOL) {
        throw new ProtocolError(`HTTP/1.1 was requested, but ${url.host} does not support it`, undefined, err);
      }
      throw err;
    }
  }
}

/** Refuse ECH options that the TLS engine cannot apply, because the caller expects them to protect the host name. */
function refuseUnsupportedECH(ech: ECHOptions | undefined, stealth: boolean | undefined): void {
  if (!ech || ech.enabled === false) return;
  if (ech.grease) throw new NLcURLError("Explicit ECH GREASE is not supported", "ERR_VALIDATION");
  if (!stealth && (ech.enabled || ech.echConfigList !== undefined)) throw new NLcURLError("Explicit ECH requires stealth TLS", "ERR_VALIDATION");
}

function sanitizeProfileHeaders(headers: Array<[string, string]>): Array<[string, string]> {
  if (supportsZstd) return headers;
  return headers.map(([k, v]) => (k.toLowerCase() === "accept-encoding" ? [k, sanitizeAcceptEncoding(v)] : [k, v]));
}
