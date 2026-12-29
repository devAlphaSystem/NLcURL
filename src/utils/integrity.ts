/**
 * Subresource Integrity (SRI) verification per W3C spec.
 * https://www.w3.org/TR/SRI/
 */
import { createHash } from "node:crypto";

/** A hash in base64 or base64url, with or without padding, and options that the specification reserves and ignores. */
const SRI_REGEX = /^(sha256|sha384|sha512)-([A-Za-z0-9+/_=-]+)(?:\?.*)?$/;

/**
 * Verify that a response body matches a Subresource Integrity hash.
 * Of several hashes, only those with the strongest algorithm count, and one of them must match.
 *
 * @param body - The response body buffer.
 * @param integrity - SRI string (e.g. "sha256-Base64Hash=="), or several separated by spaces.
 * @returns true if the body matches the integrity hash.
 */
export function verifyIntegrity(body: Buffer, integrity: string): boolean {
  const hashes = integrity
    .trim()
    .split(/\s+/)
    .map((part) => SRI_REGEX.exec(part))
    .filter((match) => match !== null);
  const strongest = hashes
    .map(([, algo]) => algo!)
    .sort()
    .at(-1);
  if (!strongest) return false;

  const actual = createHash(strongest).update(body).digest("base64");
  const accepted = [actual, actual.replace(/=+$/, "")];
  return hashes.some(([, algo, expected]) => algo === strongest && accepted.includes(expected!.replaceAll("-", "+").replaceAll("_", "/")));
}
