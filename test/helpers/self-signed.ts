import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";

/** Encode a DER element. */
export function der(tag: number, ...parts: Buffer[]): Buffer {
  const body = Buffer.concat(parts);
  const length = body.length < 128 ? [body.length] : body.length < 256 ? [0x81, body.length] : [0x82, body.length >> 8, body.length & 0xff];
  return Buffer.concat([Buffer.from([tag, ...length]), body]);
}

function oid(hex: string): Buffer {
  return der(0x06, Buffer.from(hex, "hex"));
}

/** Encode a certificate extension. The value is the DER content of the extension. */
export function extension(id: string, value: Buffer, critical = true): Buffer {
  return der(0x30, oid(id), ...(critical ? [der(0x01, Buffer.from([0xff]))] : []), der(0x04, value));
}

/** Encode one attribute of a name. The default is a UTF8String. */
export function attribute(id: string, value: string | Buffer, tag = 0x0c): Buffer {
  return der(0x31, der(0x30, oid(id), der(tag, Buffer.from(value as string))));
}

interface KeyPair {
  publicKey: KeyObject;
  privateKey: KeyObject;
}

/** A throwaway certificate with its keys. */
export interface TestCertificate {
  /** Certificate in PEM format. */
  cert: string;
  /** Certificate in DER format. */
  der: Buffer;
  /** Subject name in DER format. */
  subject: Buffer;
  keys: KeyPair;
}

export interface TestCertificateOptions {
  /** Certificate whose name and key sign this one. The default is a self-signed certificate. */
  issuer?: TestCertificate;
  /** Add BasicConstraints with CA:TRUE. */
  ca?: boolean;
  /** Path length limit for BasicConstraints. */
  pathLength?: number;
  /** Add a SubjectAltName with this DNS name. */
  host?: string;
  /** More names for the SubjectAltName, each as an encoded GeneralName. */
  names?: Buffer[];
  /** More extensions, each from `extension()`. */
  extensions?: Buffer[];
  /** Parts of the subject before the common name, each from `attribute()`. */
  subjectParts?: Buffer[];
  /** Key pair to certify. The default is a new P-256 key pair. */
  keys?: KeyPair;
  /** End of the validity as a UTCTime. The start is always 2020-01-01. */
  notAfter?: string;
  /** Serial number from 1 to 127. The default is 1. */
  serial?: number;
}

/** Create a throwaway certificate. A P-256 key must sign it. */
export function createCertificate(commonName: string, options: TestCertificateOptions = {}): TestCertificate {
  const keys = options.keys ?? generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const ecdsaSha256 = der(0x30, oid("2a8648ce3d040302"));
  const subject = der(0x30, ...(options.subjectParts ?? []), attribute("550403", commonName));
  const validity = der(0x30, der(0x17, Buffer.from("200101000000Z")), der(0x17, Buffer.from(options.notAfter ?? "491231235959Z")));

  const extensions: Buffer[] = [...(options.extensions ?? [])];
  const pathLength = options.pathLength === undefined ? [] : [der(0x02, Buffer.from([options.pathLength]))];
  if (options.ca) extensions.push(extension("551d13", der(0x30, der(0x01, Buffer.from([0xff])), ...pathLength)));
  const names = [...(options.host ? [der(0x82, Buffer.from(options.host))] : []), ...(options.names ?? [])];
  if (names.length > 0) extensions.push(extension("551d11", der(0x30, ...names), false));
  const version = extensions.length > 0 ? [der(0xa0, der(0x02, Buffer.from([2])))] : [];
  const extensionList = extensions.length > 0 ? [der(0xa3, der(0x30, ...extensions))] : [];

  const tbs = der(0x30, ...version, der(0x02, Buffer.from([options.serial ?? 1])), ecdsaSha256, options.issuer?.subject ?? subject, validity, subject, keys.publicKey.export({ type: "spki", format: "der" }), ...extensionList);
  const cert = der(0x30, tbs, ecdsaSha256, der(0x03, Buffer.from([0]), sign("sha256", tbs, (options.issuer?.keys ?? keys).privateKey)));
  return { cert: `-----BEGIN CERTIFICATE-----\n${cert.toString("base64")}\n-----END CERTIFICATE-----\n`, der: cert, subject, keys };
}

/** Create a certificate revocation list in PEM format. It is valid from 2020 to 2049 and lists the given serial numbers. */
export function createCrl(issuer: TestCertificate, serials: number[]): string {
  const ecdsaSha256 = der(0x30, oid("2a8648ce3d040302"));
  const since = der(0x17, Buffer.from("200101000000Z"));
  const revoked = serials.map((serial) => der(0x30, der(0x02, Buffer.from([serial])), since));
  const tbs = der(0x30, ecdsaSha256, issuer.subject, since, der(0x17, Buffer.from("491231235959Z")), der(0x30, ...revoked));
  const crl = der(0x30, tbs, ecdsaSha256, der(0x03, Buffer.from([0]), sign("sha256", tbs, issuer.keys.privateKey)));
  return `-----BEGIN X509 CRL-----\n${crl.toString("base64")}\n-----END X509 CRL-----\n`;
}

/** Return the key and certificate options for a TLS server or client. */
export function tlsCredentials({ cert, keys }: TestCertificate): { key: string; cert: string } {
  return { key: keys.privateKey.export({ type: "pkcs8", format: "pem" }).toString(), cert };
}

/** Create a throwaway self-signed P-256 certificate for "localhost". Clients must skip verification. */
export function createSelfSignedCert(): { key: string; cert: string } {
  return tlsCredentials(createCertificate("localhost"));
}
