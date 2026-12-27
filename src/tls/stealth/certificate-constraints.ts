import { isIP } from "node:net";
import { TLSError } from "../../core/errors.js";
import { AlertDescription } from "../constants.js";

/** One DER element. */
interface DerElement {
  tag: number;
  /** Content without the tag and length. */
  body: Buffer;
  /** Complete element. */
  raw: Buffer;
}

/** A name of the subject or of SubjectAltName. The tag is the context tag of GeneralName. */
interface GeneralName {
  tag: number;
  body: Buffer;
}

interface NameConstraints {
  permitted: GeneralName[];
  excluded: GeneralName[];
}

/** Fields of a certificate that limit the certificates below it, or that those limits apply to. */
export interface CertificateLimits {
  /** Issuer and subject have the same name, as in a certificate for a new key of the same CA. */
  selfIssued: boolean;
  /** Subject name in DER format. */
  subject: Buffer;
  /** The cA field of BasicConstraints, or `null` without the extension. */
  isCA: boolean | null;
  /** The path length limit, or `null` without a limit. */
  pathLength: number | null;
  /** The keyCertSign bit of KeyUsage, or `null` without the extension. */
  signsCertificates: boolean | null;
  nameConstraints: NameConstraints | null;
  /** Content of the SubjectAltName extension, or `null` without the extension. */
  altNames: Buffer | null;
}

const Tag = { BOOLEAN: 0x01, INTEGER: 0x02, BIT_STRING: 0x03, OCTET_STRING: 0x04, OID: 0x06, SEQUENCE: 0x30, SET: 0x31 } as const;

/** Context tags of GeneralName that this module can compare. */
const NameForm = { EMAIL: 0x81, DNS: 0x82, DIRECTORY: 0xa4, URI: 0x86, IP: 0x87 } as const;

const Extension = { KEY_USAGE: "551d0f", ALT_NAME: "551d11", BASIC_CONSTRAINTS: "551d13", NAME_CONSTRAINTS: "551d1e" } as const;

/**
 * Extensions that may be critical: those read here, and CRL points, certificate policies, policy mappings,
 * policy constraints, extended key usage and inhibit anyPolicy. OpenSSL also accepts these by default.
 */
const KNOWN_EXTENSIONS: ReadonlySet<string> = new Set([...Object.values(Extension), "551d1f", "551d20", "551d21", "551d24", "551d25", "551d36"]);

const EMAIL_ATTRIBUTE = "2a864886f70d010901";

/** Read DER elements in order. Every length must be definite and minimal. */
class DerReader {
  private position = 0;

  constructor(private readonly data: Buffer) {}

  get done(): boolean {
    return this.position === this.data.length;
  }

  /** Tag of the next element, or -1 at the end. */
  get nextTag(): number {
    return this.data[this.position] ?? -1;
  }

  read(tag?: number): DerElement {
    const start = this.position;
    const actual = this.byte();
    if ((actual & 0x1f) === 0x1f || (tag !== undefined && actual !== tag)) throw new RangeError(`Unexpected DER tag ${actual}`);

    let length = this.byte();
    if (length > 0x7f) {
      const size = length & 0x7f;
      if (size === 0 || size > 4 || this.position + size > this.data.length) throw new RangeError("Invalid DER length");
      length = this.data.readUIntBE(this.position, size);
      this.position += size;
      if (length < 0x80 || length < 2 ** (8 * (size - 1))) throw new RangeError("The DER length is not minimal");
    }
    if (length > this.data.length - this.position) throw new RangeError("The DER element is longer than its container");

    const body = this.data.subarray(this.position, this.position + length);
    this.position += length;
    return { tag: actual, body, raw: this.data.subarray(start, this.position) };
  }

  /** Read the next element only if it has one of the tags. */
  readOptional(...tags: number[]): DerElement | null {
    return tags.includes(this.nextTag) ? this.read() : null;
  }

  end(): void {
    if (!this.done) throw new RangeError("Unexpected data after a DER element");
  }

  private byte(): number {
    const value = this.data[this.position];
    if (value === undefined) throw new RangeError("Unexpected end of DER data");
    this.position++;
    return value;
  }
}

/** Open the only element in the data. */
function openSingle(data: Buffer, tag: number): DerReader {
  const reader = new DerReader(data);
  const { body } = reader.read(tag);
  reader.end();
  return new DerReader(body);
}

function readBoolean(element: DerElement | null): boolean {
  if (!element) return false;
  if (element.body.length !== 1) throw new RangeError("Invalid DER BOOLEAN");
  return element.body[0] !== 0;
}

/** Read a nonnegative INTEGER. A value above the safe range returns the largest safe integer. */
function readNonNegative(body: Buffer): number {
  if (body.length === 0 || body[0]! > 0x7f) throw new RangeError("Expected a nonnegative INTEGER");
  if (body.length > 1 && body[0] === 0 && body[1]! < 0x80) throw new RangeError("The DER INTEGER is not minimal");
  return body.length > 6 ? Number.MAX_SAFE_INTEGER : body.readUIntBE(0, body.length);
}

function unusable(cause?: Error): TLSError {
  return new TLSError("Certificate chain verification failed: invalid or unsupported certificate constraint", AlertDescription.BAD_CERTIFICATE, cause);
}

/** Run a reader and report invalid DER as a TLSError. */
function decodeConstraint<T>(read: () => T): T {
  try {
    return read();
  } catch (err) {
    if (err instanceof RangeError) throw unusable(err);
    throw err;
  }
}

/**
 * Read the limits and names of a certificate (RFC 5280 section 4.1).
 *
 * @param {Buffer} der - Certificate in DER format.
 * @returns {CertificateLimits} Fields that `checkIssuerLimits` needs.
 */
export function readCertificateLimits(der: Buffer): CertificateLimits {
  return decodeConstraint(() => {
    const tbs = new DerReader(new DerReader(der).read(Tag.SEQUENCE).body).read(Tag.SEQUENCE);
    const reader = new DerReader(tbs.body);
    reader.readOptional(0xa0);
    reader.read(Tag.INTEGER);
    reader.read(Tag.SEQUENCE);
    const issuer = reader.read(Tag.SEQUENCE).raw;
    reader.read(Tag.SEQUENCE);
    const subject = reader.read(Tag.SEQUENCE).raw;
    reader.read(Tag.SEQUENCE);
    reader.readOptional(0x81, 0xa1);
    reader.readOptional(0x82, 0xa2);
    const list = reader.readOptional(0xa3);
    reader.end();

    const extensions = list ? readExtensions(openSingle(list.body, Tag.SEQUENCE)) : new Map<string, Buffer>();
    const constraints = extensions.get(Extension.BASIC_CONSTRAINTS);
    const usage = extensions.get(Extension.KEY_USAGE);
    const names = extensions.get(Extension.NAME_CONSTRAINTS);
    const { isCA, pathLength } = constraints ? readBasicConstraints(constraints) : { isCA: null, pathLength: null };
    return {
      selfIssued: compareNames(readName(issuer), readName(subject)) === "equal",
      subject,
      isCA,
      pathLength,
      signsCertificates: usage ? readKeyCertSign(usage) : null,
      nameConstraints: names ? readNameConstraints(names) : null,
      altNames: extensions.get(Extension.ALT_NAME) ?? null,
    };
  });
}

function readExtensions(reader: DerReader): Map<string, Buffer> {
  const extensions = new Map<string, Buffer>();
  while (!reader.done) {
    const extension = new DerReader(reader.read(Tag.SEQUENCE).body);
    const oid = extension.read(Tag.OID).body.toString("hex");
    const critical = readBoolean(extension.readOptional(Tag.BOOLEAN));
    const value = extension.read(Tag.OCTET_STRING).body;
    extension.end();
    if (extensions.has(oid)) throw new RangeError(`Duplicate certificate extension ${oid}`);
    if (critical && !KNOWN_EXTENSIONS.has(oid)) throw new RangeError(`Unknown critical certificate extension ${oid}`);
    extensions.set(oid, value);
  }
  return extensions;
}

function readBasicConstraints(value: Buffer): { isCA: boolean; pathLength: number | null } {
  const reader = openSingle(value, Tag.SEQUENCE);
  const isCA = readBoolean(reader.readOptional(Tag.BOOLEAN));
  const limit = reader.readOptional(Tag.INTEGER);
  reader.end();
  return { isCA, pathLength: limit ? readNonNegative(limit.body) : null };
}

/** Read bit 5 of KeyUsage. The first byte holds the number of unused bits. */
function readKeyCertSign(value: Buffer): boolean {
  const reader = new DerReader(value);
  const { body } = reader.read(Tag.BIT_STRING);
  reader.end();
  if (body.length === 0 || body[0]! > 7) throw new RangeError("Invalid KeyUsage");
  return ((body[1] ?? 0) & 0x04) !== 0;
}

function readNameConstraints(value: Buffer): NameConstraints {
  const reader = openSingle(value, Tag.SEQUENCE);
  const permitted = reader.readOptional(0xa0);
  const excluded = reader.readOptional(0xa1);
  reader.end();
  if (!permitted && !excluded) throw new RangeError("Empty NameConstraints");
  return { permitted: permitted ? readSubtrees(permitted.body) : [], excluded: excluded ? readSubtrees(excluded.body) : [] };
}

function readSubtrees(list: Buffer): GeneralName[] {
  const reader = new DerReader(list);
  const bases: GeneralName[] = [];
  while (!reader.done) {
    const subtree = new DerReader(reader.read(Tag.SEQUENCE).body);
    const { tag, body } = subtree.read();
    if (tag >> 6 !== 2) throw new RangeError("Invalid GeneralName");
    const minimum = subtree.readOptional(0x80);
    if (minimum && readNonNegative(minimum.body) !== 0) throw new RangeError("A minimum distance is not supported");
    subtree.end();
    bases.push({ tag, body });
  }
  if (bases.length === 0) throw new RangeError("Empty list of name constraints");
  return bases;
}

/** Return every name of a certificate that name constraints can apply to. */
function readNames(certificate: CertificateLimits): GeneralName[] {
  const names: GeneralName[] = [];
  if (certificate.altNames) {
    const reader = openSingle(certificate.altNames, Tag.SEQUENCE);
    while (!reader.done) names.push(reader.read());
  }
  const subject = readName(certificate.subject);
  if (subject.length > 0) names.push({ tag: NameForm.DIRECTORY, body: certificate.subject });
  if (!certificate.altNames) {
    for (const { oid, value } of subject.flat()) if (oid === EMAIL_ATTRIBUTE) names.push({ tag: NameForm.EMAIL, body: value.body });
  }
  return names;
}

/** One attribute of a distinguished name. */
interface NameAttribute {
  oid: string;
  value: DerElement;
}

/** Read a distinguished name as a list of attribute sets. */
function readName(der: Buffer): NameAttribute[][] {
  const reader = openSingle(der, Tag.SEQUENCE);
  const parts: NameAttribute[][] = [];
  while (!reader.done) {
    const set = new DerReader(reader.read(Tag.SET).body);
    const attributes: NameAttribute[] = [];
    while (!set.done) {
      const attribute = new DerReader(set.read(Tag.SEQUENCE).body);
      attributes.push({ oid: attribute.read(Tag.OID).body.toString("hex"), value: attribute.read() });
      attribute.end();
    }
    if (attributes.length === 0) throw new RangeError("Empty attribute set in a name");
    parts.push(attributes);
  }
  return parts;
}

/** Result of a comparison. "unknown" means that the encodings do not allow a safe answer. */
type Comparison = "equal" | "different" | "unknown";

/** Combine the results of parts that must all be equal. */
function combine(results: Comparison[]): Comparison {
  if (results.includes("different")) return "different";
  return results.includes("unknown") ? "unknown" : "equal";
}

function compareNames(a: NameAttribute[][], b: NameAttribute[][]): Comparison {
  return a.length === b.length ? comparePrefix(a, b) : "different";
}

/** Check whether the parts of the base are the first parts of the name (RFC 5280 section 7.1). */
function comparePrefix(base: NameAttribute[][], name: NameAttribute[][]): Comparison {
  if (base.length > name.length) return "different";
  return combine(base.map((part, i) => compareAttributeSets(part, name[i]!)));
}

function compareAttributeSets(a: NameAttribute[], b: NameAttribute[]): Comparison {
  if (a.length !== b.length) return "different";
  return combine(
    a.map(({ oid, value }) => {
      const results = b.filter((other) => other.oid === oid).map((other) => compareValues(value, other.value));
      if (results.includes("equal")) return "equal";
      return results.includes("unknown") ? "unknown" : "different";
    }),
  );
}

function compareValues(a: DerElement, b: DerElement): Comparison {
  if (a.raw.equals(b.raw)) return "equal";
  const [left, right] = [prepareValue(a), prepareValue(b)];
  if (!left || !right) return "unknown";
  if (left.text !== right.text) return "different";
  return left.exact && right.exact ? "equal" : "unknown";
}

/**
 * Prepare a string for a comparison that ignores case and extra spaces (RFC 4518 section 2).
 * The result is exact for ASCII text only. For other text it can only show that two values differ.
 */
function prepareValue({ tag, body }: DerElement): { text: string; exact: boolean } | null {
  let text: string;
  switch (tag) {
    case 0x0c:
      text = body.toString("utf8");
      break;
    case 0x12:
    case 0x13:
    case 0x14:
    case 0x16:
      text = body.toString("latin1");
      break;
    case 0x1e:
      if (body.length % 2 !== 0) return null;
      text = Buffer.from(body).swap16().toString("utf16le");
      break;
    default:
      return null;
  }
  const exact = /^[\x20-\x7e]*$/.test(text);
  if (!exact) text = text.replace(/\p{Default_Ignorable_Code_Point}|\p{Cc}/gu, "").normalize("NFKC");
  return { text: text.toLowerCase().replace(/\s+/gu, " ").trim(), exact };
}

const DNS_NAME = /^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*$/;

/** Read a DNS name in lower case. An invalid name has no safe comparison. */
function dnsName(text: string): string {
  const name = text.toLowerCase();
  if (!DNS_NAME.test(name)) throw new RangeError("Invalid DNS name in a constrained certificate");
  return name;
}

function ascii(body: Buffer): string {
  if (body.some((byte) => byte > 0x7f)) throw new RangeError("Expected an IA5String");
  return body.toString("latin1");
}

/** Check whether a host is inside a DNS constraint. A leading dot excludes the base itself, an empty base has every host. */
function isInDnsSubtree(host: string, base: string): boolean {
  if (base === "") return true;
  if (base.startsWith(".")) return host.endsWith(`.${dnsName(base.slice(1))}`);
  const name = dnsName(base);
  return host === name || host.endsWith(`.${name}`);
}

/** Check a host against a URI or email constraint: one exact host, or every host below a leading dot. */
function isInHostConstraint(host: string, base: string): boolean {
  return base.startsWith(".") ? host.endsWith(`.${dnsName(base.slice(1))}`) : host === dnsName(base);
}

function uriHost(uri: string): string {
  const authority = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(uri)?.[1];
  const host = authority?.slice(authority.lastIndexOf("@") + 1).replace(/:\d*$/, "");
  if (!host || isIP(host) !== 0) throw new RangeError("A constrained URI needs a DNS host");
  return dnsName(host);
}

function mailbox(address: string): { local: string; host: string } {
  const at = address.lastIndexOf("@");
  const local = address.slice(0, at);
  if (at < 1 || !/^[\w!#$%&'*+/=?^`{|}~.-]+$/.test(local)) throw new RangeError("Invalid mailbox in a constrained certificate");
  return { local, host: dnsName(address.slice(at + 1)) };
}

function isEmailInConstraint(address: string, base: string): boolean {
  const { local, host } = mailbox(address);
  if (!base.includes("@")) return isInHostConstraint(host, base);
  const required = mailbox(base);
  return local === required.local && host === required.host;
}

/** Compare an address with a constraint of an address and a mask of the same size. */
function isInSubnet(address: Buffer, subnet: Buffer): boolean {
  if ((address.length !== 4 && address.length !== 16) || (subnet.length !== 8 && subnet.length !== 32)) throw new RangeError("Invalid address in a constrained certificate");
  const size = address.length;
  if (subnet.length !== size * 2) return false;
  return address.every((byte, i) => ((byte ^ subnet[i]!) & subnet[size + i]!) === 0);
}

/** Check whether a name is inside the constraint of the same form. Throws when there is no safe answer. */
function isInSubtree(name: GeneralName, base: GeneralName): boolean {
  switch (name.tag) {
    case NameForm.DNS: {
      const host = ascii(name.body);
      const labels = host.startsWith("*.") ? `*.${dnsName(host.slice(2))}` : dnsName(host);
      return isInDnsSubtree(labels, ascii(base.body));
    }
    case NameForm.IP:
      return isInSubnet(name.body, base.body);
    case NameForm.URI:
      return isInHostConstraint(uriHost(ascii(name.body)), ascii(base.body));
    case NameForm.EMAIL:
      return isEmailInConstraint(ascii(name.body), ascii(base.body));
    case NameForm.DIRECTORY: {
      const result = comparePrefix(readName(base.body), readName(name.body));
      if (result === "unknown") throw new RangeError("Names with these encodings cannot be compared");
      return result === "equal";
    }
    default:
      throw new RangeError("Unsupported form of name constraint");
  }
}

/** A name must be outside every excluded subtree, and inside a permitted one if its form has any (RFC 5280 section 4.2.1.10). */
function isNameAllowed(name: GeneralName, { permitted, excluded }: NameConstraints): boolean {
  const sameForm = ({ tag }: GeneralName) => tag === name.tag;
  const isInside = (base: GeneralName) => isInSubtree(name, base);
  if (excluded.filter(sameForm).map(isInside).includes(true)) return false;
  const bases = permitted.filter(sameForm);
  return bases.length === 0 || bases.map(isInside).includes(true);
}

/**
 * Check the certificates below a CA against the limits of the CA (RFC 5280 sections 4.2.1.9 and 4.2.1.10).
 *
 * @param {CertificateLimits} issuer - CA that signed the last certificate of the path.
 * @param {CertificateLimits[]} path - Verified certificates below the CA, from the leaf up.
 * @param {string} hostname - Host that the client connects to.
 */
export function checkIssuerLimits(issuer: CertificateLimits, path: readonly CertificateLimits[], hostname: string): void {
  if (issuer.isCA === false || issuer.signsCertificates === false) {
    throw new TLSError("Certificate chain verification failed: issuer is not a CA", AlertDescription.BAD_CERTIFICATE);
  }

  const intermediates = path.slice(1).filter(({ selfIssued }) => !selfIssued);
  if (issuer.pathLength !== null && intermediates.length > issuer.pathLength) {
    throw new TLSError("Certificate chain verification failed: path length constraint exceeded", AlertDescription.BAD_CERTIFICATE);
  }

  const constraints = issuer.nameConstraints;
  if (!constraints) return;
  const allowed = decodeConstraint(() => {
    const host: GeneralName = { tag: NameForm.DNS, body: Buffer.from(hostname, "latin1") };
    if (isIP(hostname) === 0 && !isNameAllowed(host, { permitted: [], excluded: constraints.excluded })) return false;
    return [path[0]!, ...intermediates].every((certificate) => readNames(certificate).every((name) => isNameAllowed(name, constraints)));
  });
  if (!allowed) throw new TLSError("Certificate chain verification failed: name constraint violated", AlertDescription.BAD_CERTIFICATE);
}
