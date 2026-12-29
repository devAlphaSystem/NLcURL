const MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];

/** The date formats of RFC 9110 section 5.6.7. The last one has no time zone, but is UTC. */
const HTTP_DATE_FORMATS = [/^(?:mon|tue|wed|thu|fri|sat|sun), (?<day>\d{2}) (?<month>[a-z]{3}) (?<year>\d{4}) (?<time>\d{2}:\d{2}:\d{2}) GMT$/i, /^(?:mon|tues|wednes|thurs|fri|satur|sun)day, (?<day>\d{2})-(?<month>[a-z]{3})-(?<year>\d{2}) (?<time>\d{2}:\d{2}:\d{2}) GMT$/i, /^(?:mon|tue|wed|thu|fri|sat|sun) (?<month>[a-z]{3}) (?<day>[ \d]\d) (?<time>\d{2}:\d{2}:\d{2}) (?<year>\d{4})$/i];

/** Return the time of an HTTP date in milliseconds, or `undefined` if the text is no valid date. */
function parseHttpDate(value: string): number | undefined {
  const parts = HTTP_DATE_FORMATS.map((format) => format.exec(value)?.groups).find((groups) => groups !== undefined);
  if (!parts) return undefined;

  const month = MONTHS.indexOf(parts["month"]!.toLowerCase());
  const day = Number(parts["day"]);
  const [hours, minutes, seconds] = parts["time"]!.split(":").map(Number) as [number, number, number];
  if (month === -1 || hours > 23 || minutes > 59 || seconds > 60) return undefined;

  let year = Number(parts["year"]);
  if (parts["year"]!.length === 2) {
    const limit = new Date();
    year += limit.getUTCFullYear() - (limit.getUTCFullYear() % 100);
    limit.setUTCFullYear(limit.getUTCFullYear() + 50);
    if (Date.UTC(year, month, day, hours, minutes, seconds) > limit.getTime()) year -= 100;
  }

  if (new Date(Date.UTC(year, month, day)).getUTCDate() !== day) return undefined;
  return Date.UTC(year, month, day, hours, minutes, seconds);
}

/**
 * Parse a Retry-After header value into milliseconds.
 *
 * @param {string} value - Raw Retry-After header (seconds or HTTP date).
 * @returns {number|undefined} Delay in milliseconds, or `undefined` if unparseable.
 */
export function parseRetryAfter(value: string): number | undefined {
  if (!value) return undefined;

  const trimmed = value.trim();

  if (/^\d+$/.test(trimmed)) {
    const seconds = parseInt(trimmed, 10);
    if (Number.isFinite(seconds) && seconds >= 0) {
      return seconds * 1000;
    }
  }

  const time = parseHttpDate(trimmed);
  return time === undefined ? undefined : Math.max(0, time - Date.now());
}

/**
 * Extract the retry delay from response headers.
 *
 * @param {Record<string, string>} headers - Response headers.
 * @returns {number|undefined} Delay in milliseconds, or `undefined` if no Retry-After header.
 */
export function getRetryAfterMs(headers: Record<string, string>): number | undefined {
  const value = headers["retry-after"];
  if (!value) return undefined;
  return parseRetryAfter(value);
}
