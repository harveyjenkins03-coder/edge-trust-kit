/**
 * Deterministic canonical JSON and exact decimal rounding for cross-runtime signature parity.
 */

export type JsonObject = Record<string, unknown>;

/**
 * Serialises any JSON-compatible value with lexicographically sorted object keys
 * and zero insignificant whitespace, so signatures match byte-for-byte across
 * Python (`json.dumps(..., sort_keys=True, separators=(",", ":"))`), Rust, and JS.
 */
export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",")}]`;
  }
  if (value !== null && typeof value === "object") {
    const obj = value as JsonObject;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
    return `{${pairs.join(",")}}`;
  }
  const encoded = JSON.stringify(value);
  if (encoded === undefined) {
    throw new TypeError("Value is not JSON-serialisable");
  }
  return encoded;
}

/**
 * IEEE-754 exact half-to-even ("banker's rounding") for finite non-negative numbers
 * up to 1e9, matching Python's `round(x, decimals)` on exact binary-float decimal
 * expansions (e.g. `roundHalfToEven(0.03125, 4) === 0.0312`).
 */
export function roundHalfToEven(x: number, decimals = 4): number {
  if (!Number.isFinite(x) || x < 0 || x > 1e9) {
    throw new RangeError(`roundHalfToEven expects finite x in [0, 1e9], got ${x}`);
  }
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 8) {
    throw new RangeError(`decimals must be an integer in [0, 8], got ${decimals}`);
  }
  const expanded = x.toFixed(100);
  const [intPart = "0", fracPart = ""] = expanded.split(".");
  const keep = fracPart.slice(0, decimals);
  const rest = fracPart.slice(decimals);
  let scaled = BigInt(intPart + keep);
  const nextDigit = rest[0] ?? "0";
  const hasTrailingNonZero = /[1-9]/.test(rest.slice(1));
  if (nextDigit > "5" || (nextDigit === "5" && (hasTrailingNonZero || scaled % 2n === 1n))) {
    scaled += 1n;
  }
  return Number(scaled) / 10 ** decimals;
}

/** Whole-second UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`). */
export function formatUtcSeconds(epochSeconds: number): string {
  if (!Number.isFinite(epochSeconds)) {
    throw new RangeError("epochSeconds must be finite");
  }
  return new Date(Math.floor(epochSeconds) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

const UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

/** Strictly parses a whole-second UTC timestamp into epoch seconds, or returns null. */
export function parseUtcSeconds(value: unknown): number | null {
  if (typeof value !== "string" || !UTC_RE.test(value)) {
    return null;
  }
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms / 1000 : null;
}

/** Clips an untrusted value for error messages so hostile upstreams cannot flood logs. */
export function clipForLog(value: unknown, maxLen = 200): string {
  const text =
    typeof value === "number" || typeof value === "string"
      ? String(value)
      : (JSON.stringify(value) ?? String(value));
  return text.length > maxLen ? `${text.slice(0, maxLen)}...` : text;
}
