import { constants, verify, X509Certificate, type KeyObject } from "node:crypto";
import { isIP } from "node:net";
import { brotliDecompressSync } from "node:zlib";
import { TLSError } from "../../core/errors.js";
import { BufferReader } from "../../utils/buffer-reader.js";
import { bareHost } from "../../utils/url.js";
import { AlertDescription, CertCompressAlg, ExtensionType, ProtocolVersion, SignatureScheme } from "../constants.js";
import { verifyPinnedPublicKey } from "../pin-verification.js";
import { checkIssuerLimits, readCertificateLimits } from "./certificate-constraints.js";
import { readOfferedValues } from "./client-hello.js";

/** Rules that decide whether a server certificate is accepted. */
export interface ServerCertificatePolicy {
  /** Server hostname for SNI and certificate verification. */
  hostname: string;
  /** Skip the chain, validity and hostname checks. Pins and the proof of the private key still apply. */
  insecure: boolean;
  /** Optional SPKI pin(s) for public-key pinning. */
  pinnedPublicKey?: string | string[];
  /** Trusted root certificates in PEM format. */
  trustedRoots: readonly string[];
}

/** Maximum certificate chain depth to prevent resource exhaustion attacks. */
const MAX_CHAIN_DEPTH = 10;

/**
 * Run a parser and report a read past the end of the message as a TLSError.
 *
 * @param {string} name - Message name for the error.
 * @param {Function} parse - Parser to run.
 * @returns {T} Result of the parser.
 */
export function decodeMessage<T>(name: string, parse: () => T): T {
  try {
    return parse();
  } catch (err) {
    if (err instanceof RangeError) throw new TLSError(`Malformed ${name} message`, AlertDescription.DECODE_ERROR, err);
    throw err;
  }
}

/**
 * Check a server Certificate message and return the public key of its leaf certificate.
 *
 * @param {Buffer} body - Certificate message without the handshake header.
 * @param {number} version - Negotiated protocol version. It decides the framing of the list.
 * @param {ServerCertificatePolicy} policy - Rules that the certificate must meet.
 * @returns {KeyObject} Key that must sign the handshake.
 */
export function authenticateServerCertificate(body: Buffer, version: number, policy: ServerCertificatePolicy): KeyObject {
  const certs = decodeMessage("Certificate", () => parseCertificateList(body, version));
  const leaf = parseCertificate(certs[0]!);

  if (!policy.insecure) {
    if (version === ProtocolVersion.TLS_1_3 && certs.length > MAX_CHAIN_DEPTH) {
      throw new TLSError(`Certificate chain too deep (${certs.length} > ${MAX_CHAIN_DEPTH})`, AlertDescription.BAD_CERTIFICATE);
    }
    const host = bareHost(policy.hostname);
    if (!(isIP(host) !== 0 ? leaf.checkIP(host) : leaf.checkHost(host, { subject: "never", partialWildcards: false }))) {
      throw new TLSError(`Certificate hostname mismatch: expected ${policy.hostname}`, AlertDescription.BAD_CERTIFICATE);
    }
    verifyCertificateChain(leaf, certs, policy.trustedRoots, host);
  }
  if (policy.pinnedPublicKey) verifyPinnedPublicKey(certs[0]!, policy.pinnedPublicKey);

  try {
    return leaf.publicKey;
  } catch (err) {
    throw new TLSError("Server certificate has an unsupported public key", AlertDescription.BAD_CERTIFICATE, err as Error);
  }
}

/**
 * Return the Certificate message inside a CompressedCertificate message (RFC 8879).
 *
 * @param {Buffer} body - CompressedCertificate message without the handshake header.
 * @param {Buffer} clientHello - ClientHello handshake message that the server answered.
 * @returns {Buffer} Certificate message without the handshake header.
 */
export function decompressCertificate(body: Buffer, clientHello: Buffer): Buffer {
  const offered = readOfferedValues(clientHello, ExtensionType.COMPRESS_CERTIFICATE);
  if (offered.length === 0) {
    throw new TLSError("Server sent a compressed certificate without an offer", AlertDescription.UNEXPECTED_MESSAGE);
  }

  const { algorithm, length, data } = decodeMessage("CompressedCertificate", () => {
    const reader = new BufferReader(body);
    const fields = { algorithm: reader.readUInt16(), length: reader.readUInt24(), data: reader.readVector24() };
    if (fields.data.length === 0 || reader.remaining > 0) throw new RangeError("Invalid length of the compressed data");
    return fields;
  });
  if (algorithm !== CertCompressAlg.BROTLI || !offered.includes(algorithm)) {
    throw new TLSError(`Unsupported certificate compression algorithm: ${algorithm}`, AlertDescription.ILLEGAL_PARAMETER);
  }

  if (length === 0) throw new TLSError("Compressed certificate declares a length of zero", AlertDescription.BAD_CERTIFICATE);

  let certificate: Buffer;
  try {
    certificate = brotliDecompressSync(data, { maxOutputLength: length });
  } catch (err) {
    throw new TLSError("Certificate decompression failed", AlertDescription.BAD_CERTIFICATE, err as Error);
  }
  if (certificate.length !== length) {
    throw new TLSError(`Decompressed certificate has ${certificate.length} bytes, expected ${length}`, AlertDescription.BAD_CERTIFICATE);
  }
  return certificate;
}

/** What a signature scheme requires of the key. TLS 1.3 also binds each ECDSA scheme to one curve. */
interface SignatureRule {
  keyType: "ec" | "ed25519" | "ed448" | "rsa" | "rsa-pss";
  /** Digest, or `null` when the algorithm has its own. */
  hash: "sha256" | "sha384" | "sha512" | null;
  curve?: string;
  /** Salt length of RSA-PSS. */
  saltLength?: number;
}

/** RSA PKCS#1 v1.5 is for TLS 1.2 only (RFC 8446 section 4.2.3). SHA-1 is never accepted. */
const SIGNATURE_RULES: ReadonlyMap<number, SignatureRule> = new Map<number, SignatureRule>([
  [SignatureScheme.ECDSA_SECP256R1_SHA256, { keyType: "ec", hash: "sha256", curve: "prime256v1" }],
  [SignatureScheme.ECDSA_SECP384R1_SHA384, { keyType: "ec", hash: "sha384", curve: "secp384r1" }],
  [SignatureScheme.ECDSA_SECP521R1_SHA512, { keyType: "ec", hash: "sha512", curve: "secp521r1" }],
  [SignatureScheme.RSA_PSS_RSAE_SHA256, { keyType: "rsa", hash: "sha256", saltLength: 32 }],
  [SignatureScheme.RSA_PSS_RSAE_SHA384, { keyType: "rsa", hash: "sha384", saltLength: 48 }],
  [SignatureScheme.RSA_PSS_RSAE_SHA512, { keyType: "rsa", hash: "sha512", saltLength: 64 }],
  [SignatureScheme.RSA_PSS_PSS_SHA256, { keyType: "rsa-pss", hash: "sha256", saltLength: 32 }],
  [SignatureScheme.RSA_PSS_PSS_SHA384, { keyType: "rsa-pss", hash: "sha384", saltLength: 48 }],
  [SignatureScheme.RSA_PSS_PSS_SHA512, { keyType: "rsa-pss", hash: "sha512", saltLength: 64 }],
  [SignatureScheme.RSA_PKCS1_SHA256, { keyType: "rsa", hash: "sha256" }],
  [SignatureScheme.RSA_PKCS1_SHA384, { keyType: "rsa", hash: "sha384" }],
  [SignatureScheme.RSA_PKCS1_SHA512, { keyType: "rsa", hash: "sha512" }],
  [SignatureScheme.ED25519, { keyType: "ed25519", hash: null }],
  [SignatureScheme.ED448, { keyType: "ed448", hash: null }],
]);

/** A signature that the server sent to prove that it has the private key of its certificate. */
export interface ServerProof {
  /** Name of the message that carries the signature. */
  message: "CertificateVerify" | "ServerKeyExchange";
  /** Negotiated protocol version. */
  version: number;
  scheme: number;
  signature: Buffer;
  /** Data that the server signed. */
  content: Buffer;
  /** Key of the accepted certificate. */
  key: KeyObject;
  /** ClientHello handshake message that the server answered. */
  clientHello: Buffer;
}

/**
 * Verify a signature of the server. The client must have offered its scheme, and the scheme must fit the key.
 *
 * @param {ServerProof} proof - Signature with its context.
 */
export function verifyServerProof({ message, version, scheme, signature, content, key, clientHello }: ServerProof): void {
  const name = `0x${scheme.toString(16)}`;
  const isTLS13 = version === ProtocolVersion.TLS_1_3;
  const rule = SIGNATURE_RULES.get(scheme);
  const isPkcs1 = rule?.keyType === "rsa" && rule.saltLength === undefined;
  if (!rule || (isTLS13 && isPkcs1)) {
    throw new TLSError(`Unsupported ${message} signature scheme: ${name}`, AlertDescription.ILLEGAL_PARAMETER);
  }
  if (!readOfferedValues(clientHello, ExtensionType.SIGNATURE_ALGORITHMS).includes(scheme)) {
    throw new TLSError(`Server selected an unoffered signature scheme: ${name}`, AlertDescription.ILLEGAL_PARAMETER);
  }
  const hasCurve = !isTLS13 || rule.curve === undefined || key.asymmetricKeyDetails?.namedCurve === rule.curve;
  if (key.asymmetricKeyType !== rule.keyType || !hasCurve) {
    throw new TLSError(`${message} scheme ${name} does not match the key of the certificate`, AlertDescription.ILLEGAL_PARAMETER);
  }

  const options = rule.saltLength === undefined ? { key } : { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: rule.saltLength };
  let ok: boolean;
  try {
    ok = verify(rule.hash, content, options, signature);
  } catch (err) {
    throw new TLSError(`${message} signature verification failed`, AlertDescription.DECRYPT_ERROR, err as Error);
  }
  if (!ok) throw new TLSError(`${message} signature verification failed`, AlertDescription.DECRYPT_ERROR);
}

function parseCertificateList(body: Buffer, version: number): Buffer[] {
  const isTLS13 = version === ProtocolVersion.TLS_1_3;
  const reader = new BufferReader(body);
  if (isTLS13 && reader.readVector8().length > 0) throw new RangeError("The request context must be empty");
  const list = new BufferReader(reader.readVector24());
  if (reader.remaining > 0) throw new RangeError("Unexpected data after the certificate list");

  const certs: Buffer[] = [];
  while (list.remaining > 0) {
    const cert = list.readVector24();
    if (cert.length === 0) throw new RangeError("Empty certificate entry");
    certs.push(cert);
    if (isTLS13) list.readVector16();
  }
  if (certs.length === 0) throw new TLSError("Server sent empty certificate chain", AlertDescription.DECODE_ERROR);
  return certs;
}

function parseCertificate(der: Buffer): X509Certificate {
  try {
    return new X509Certificate(der);
  } catch (err) {
    throw new TLSError("Server sent an invalid certificate", AlertDescription.BAD_CERTIFICATE, err as Error);
  }
}

function isValidNow(cert: X509Certificate): boolean {
  const now = new Date();
  return now >= new Date(cert.validFrom) && now <= new Date(cert.validTo);
}

/** Check the signature of a certificate. A key that cannot verify it counts as a failure. */
function isSignedBy(cert: X509Certificate, issuer: X509Certificate): boolean {
  try {
    return cert.verify(issuer.publicKey);
  } catch {
    return false;
  }
}

/**
 * Follow the chain from the leaf to a trusted root and verify every signature on the way.
 *
 * A trusted root that signed the current certificate ends the path, so the rest of the list is not used.
 * Every CA of the path, also the root, limits the certificates below it.
 */
function verifyCertificateChain(leaf: X509Certificate, certs: Buffer[], trustedRoots: readonly string[], hostname: string): void {
  if (!isValidNow(leaf)) {
    throw new TLSError("Certificate has expired or is not yet valid", AlertDescription.CERTIFICATE_EXPIRED);
  }
  const roots = trustedRoots.map((pem) => new X509Certificate(pem)).filter(isValidNow);

  let cert = leaf;
  const path = [readCertificateLimits(leaf.raw)];
  for (let i = 1; ; i++) {
    if (roots.some((root) => root.raw.equals(cert.raw))) return;
    const issuingRoots = roots.filter((root) => cert.checkIssued(root));
    const signingRoots = issuingRoots.filter((root) => isSignedBy(cert, root));
    let refusal: unknown;
    for (const root of signingRoots) {
      try {
        return checkIssuerLimits(readCertificateLimits(root.raw), path, hostname);
      } catch (err) {
        refusal ??= err;
      }
    }
    if (refusal) throw refusal;

    const issuer = i < certs.length ? parseCertificate(certs[i]!) : undefined;
    if (!issuer || !cert.checkIssued(issuer)) {
      if (issuingRoots.length > 0) throw new TLSError("Certificate chain verification failed: invalid signature", AlertDescription.BAD_CERTIFICATE);
      throw new TLSError(issuer ? "Certificate chain verification failed: issuer mismatch" : "Certificate chain does not terminate at a trusted root CA", AlertDescription.UNKNOWN_CA);
    }
    if (issuer.ca !== true) {
      throw new TLSError("Certificate chain verification failed: issuer is not a CA", AlertDescription.BAD_CERTIFICATE);
    }
    if (!isValidNow(issuer)) {
      throw new TLSError("Intermediate certificate has expired or is not yet valid", AlertDescription.CERTIFICATE_EXPIRED);
    }
    if (!isSignedBy(cert, issuer)) {
      throw new TLSError("Certificate chain verification failed: invalid signature", AlertDescription.BAD_CERTIFICATE);
    }
    const limits = readCertificateLimits(issuer.raw);
    checkIssuerLimits(limits, path, hostname);
    path.push(limits);
    cert = issuer;
  }
}
