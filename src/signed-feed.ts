/**
 * Fail-closed Ed25519 signed feeds for WebCrypto / Cloudflare Workers.
 *
 * Guarantees:
 * - Only accepts a 32-byte base64 Ed25519 seed, wrapped in RFC 8410 PKCS#8 DER.
 * - Zeroes intermediate seed/DER byte buffers immediately after import.
 * - Refuses to sign unless the seed's derived public key matches the pinned public key.
 * - Verifies the generated signature against the pinned public key before persisting.
 * - Preserves the last-known-good feed in KV whenever fetch, validation, signing, or
 *   monotonicity checks fail.
 */

import { canonicalJson, clipForLog, formatUtcSeconds, parseUtcSeconds } from "./canonical-json.js";

/** Error raised when a feed refresh or verification fails closed. */
export class FeedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FeedError";
  }
}

export interface SignedEnvelope<TPayload extends { generated_utc: string }> {
  payload: TPayload;
  kid: string;
  sig: string;
}

export interface KeyValueStore {
  get(key: string): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
}

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface BoundedFetchOptions {
  method?: "GET" | "POST";
  body?: Record<string, unknown>;
  headers?: Record<string, string>;
  timeoutMs?: number;
  maxBytes?: number;
  userAgent?: string;
}

export interface RefreshSignedFeedOptions<TPayload extends { generated_utc: string }> {
  store: KeyValueStore;
  storageKey: string;
  kid: string;
  signingSeedBase64: unknown;
  pinnedPublicKeyBase64: unknown;
  nowMs?: number;
  maxFutureSkewSeconds?: number;
  buildPayload: (nowSeconds: number) => Promise<TPayload>;
  validatePayload: (payload: TPayload, nowSeconds: number) => void;
}

export type RefreshResult =
  | { ok: true; generatedUtc: string }
  | { ok: false; reason: string };

const BASE64_32_BYTES_RE = /^[A-Za-z0-9+/]{43}=$/;
// RFC 8410 PKCS#8 PrivateKeyInfo prefix for a 32-byte Ed25519 seed.
const PKCS8_ED25519_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

function base64UrlToBase64(b64url: string): string {
  const standard = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const pad = (4 - (standard.length % 4)) % 4;
  return standard + "=".repeat(pad);
}

/**
 * Imports a base64 32-byte Ed25519 seed into WebCrypto and returns the signing key
 * alongside its derived 32-byte raw public key (base64). Refuses any other input.
 */
export async function importEd25519Seed(
  seedBase64: unknown,
): Promise<{ privateKey: CryptoKey; publicKeyBase64: string }> {
  const trimmed = typeof seedBase64 === "string" ? seedBase64.trim() : "";
  if (!BASE64_32_BYTES_RE.test(trimmed)) {
    throw new FeedError("Signing seed is missing or not a base64 32-byte Ed25519 seed");
  }
  const seed = base64ToBytes(trimmed);
  if (seed.length !== 32) {
    seed.fill(0);
    throw new FeedError("Signing seed decoded to an unexpected length");
  }

  const der = new Uint8Array(PKCS8_ED25519_PREFIX.length + 32);
  der.set(PKCS8_ED25519_PREFIX, 0);
  der.set(seed, PKCS8_ED25519_PREFIX.length);
  seed.fill(0);

  try {
    const privateKey = await crypto.subtle.importKey("pkcs8", der, { name: "Ed25519" }, true, ["sign"]);
    const jwk = (await crypto.subtle.exportKey("jwk", privateKey)) as JsonWebKey;
    if (!jwk.x) {
      throw new Error("Missing public coordinate");
    }
    const pubBytes = base64ToBytes(base64UrlToBase64(jwk.x));
    if (pubBytes.length !== 32) {
      throw new Error("Unexpected public key length");
    }
    return { privateKey, publicKeyBase64: bytesToBase64(pubBytes) };
  } catch {
    // Deliberately generic: never echo seed material into error strings.
    throw new FeedError("Signing seed was rejected by WebCrypto");
  } finally {
    der.fill(0);
  }
}

/**
 * Generates a fresh Ed25519 32-byte seed and matching base64 public key (useful for tests/CLI).
 */
export async function generateEd25519Keypair(): Promise<{ seedBase64: string; publicKeyBase64: string }> {
  const seed = new Uint8Array(32);
  crypto.getRandomValues(seed);
  const seedBase64 = bytesToBase64(seed);
  seed.fill(0);
  const { publicKeyBase64 } = await importEd25519Seed(seedBase64);
  return { seedBase64, publicKeyBase64 };
}

/**
 * Verifies a `{ payload, kid, sig }` envelope against a map of pinned public keys.
 * Fails closed on unknown `kid`, malformed signature, or cryptographic mismatch.
 */
export async function verifySignedEnvelope<TPayload extends { generated_utc: string }>(
  envelope: unknown,
  pinnedKeysByKid: Readonly<Record<string, string>>,
): Promise<TPayload> {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    throw new FeedError("Envelope must be a JSON object");
  }
  const { payload, kid, sig } = envelope as Partial<SignedEnvelope<TPayload>>;
  if (typeof kid !== "string" || !Object.prototype.hasOwnProperty.call(pinnedKeysByKid, kid)) {
    throw new FeedError(`Unknown key id: ${clipForLog(kid)}`);
  }
  const pinnedPub = pinnedKeysByKid[kid];
  if (typeof pinnedPub !== "string" || !BASE64_32_BYTES_RE.test(pinnedPub.trim())) {
    throw new FeedError(`Pinned public key for ${kid} is invalid`);
  }
  if (typeof sig !== "string" || sig.length === 0) {
    throw new FeedError("Missing signature");
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new FeedError("Missing payload object");
  }

  let sigBytes: Uint8Array<ArrayBuffer>;
  try {
    sigBytes = base64ToBytes(sig);
  } catch {
    throw new FeedError("Signature is not valid base64");
  }
  if (sigBytes.length !== 64) {
    throw new FeedError("Ed25519 signature must be 64 bytes");
  }

  const pubKey = await crypto.subtle.importKey(
    "raw",
    base64ToBytes(pinnedPub.trim()),
    { name: "Ed25519" },
    false,
    ["verify"],
  );
  const canonicalBytes = new TextEncoder().encode(canonicalJson(payload));
  const valid = await crypto.subtle.verify("Ed25519", pubKey, sigBytes, canonicalBytes);
  if (!valid) {
    throw new FeedError("Signature verification failed");
  }
  return payload;
}

/**
 * Fetches JSON from an upstream endpoint with strict fail-closed bounds:
 * HTTPS-only, manual redirects (rejects 3xx hops), byte cap, fatal UTF-8, and timeout.
 */
export async function fetchJsonBounded(
  fetchFn: FetchLike,
  sourceName: string,
  url: string,
  options: BoundedFetchOptions = {},
): Promise<Record<string, unknown>> {
  if (!url.startsWith("https://")) {
    throw new FeedError(`${sourceName}: HTTPS is required`);
  }
  const timeoutMs = options.timeoutMs ?? 20_000;
  const maxBytes = options.maxBytes ?? 5 * 1024 * 1024;
  let parsed: unknown;
  try {
    const headers: Record<string, string> = {
      Accept: "application/json",
      ...(options.body !== undefined ? { "Content-Type": "application/json" } : {}),
      ...(options.userAgent ? { "User-Agent": options.userAgent } : {}),
      ...options.headers,
    };
    const init: RequestInit = {
      method: options.method ?? "GET",
      headers,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    };
    if (options.body !== undefined) {
      init.body = JSON.stringify(options.body);
    }
    const res = await fetchFn(url, init);
    if (res.status >= 300 && res.status < 400) {
      throw new FeedError(`${sourceName}: redirects are refused (HTTP ${res.status})`);
    }
    if (!res.ok) {
      throw new FeedError(`${sourceName}: upstream answered HTTP ${res.status}`);
    }
    const announced = Number(res.headers.get("content-length") ?? 0);
    if (Number.isFinite(announced) && announced > maxBytes) {
      throw new FeedError(`${sourceName}: response exceeds ${maxBytes} bytes`);
    }
    const raw = new Uint8Array(await res.arrayBuffer());
    if (raw.byteLength > maxBytes) {
      throw new FeedError(`${sourceName}: response exceeds ${maxBytes} bytes`);
    }
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(raw);
    parsed = JSON.parse(text);
  } catch (err) {
    if (err instanceof FeedError) throw err;
    throw new FeedError(`${sourceName}: fetch failed (${err instanceof Error ? err.name : "Error"})`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new FeedError(`${sourceName}: response root must be a JSON object`);
  }
  return parsed as Record<string, unknown>;
}

async function readStoredGeneratedUtc(store: KeyValueStore, key: string): Promise<number | null> {
  const existing = await store.get(key);
  if (existing === null) return null;
  try {
    const doc = JSON.parse(existing) as { payload?: { generated_utc?: unknown } };
    return parseUtcSeconds(doc.payload?.generated_utc);
  } catch {
    return null;
  }
}

/**
 * Executes one atomic, fail-closed feed refresh:
 * 1. Validates the pinned public key and ensures the signing seed derives that exact key.
 * 2. Builds and validates the candidate payload (including future-clock-skew guard).
 * 3. Signs `canonicalJson(payload)` with Ed25519 and verifies against the pinned public key.
 * 4. Checks monotonicity against the stored feed (`generated_utc` must not move backwards).
 * 5. Persists `{ payload, kid, sig }` only after every check passes.
 */
export async function refreshSignedFeed<TPayload extends { generated_utc: string }>(
  options: RefreshSignedFeedOptions<TPayload>,
): Promise<RefreshResult> {
  try {
    const nowSeconds = (options.nowMs ?? Date.now()) / 1000;
    const maxFutureSkew = options.maxFutureSkewSeconds ?? 300;
    const pinned =
      typeof options.pinnedPublicKeyBase64 === "string" ? options.pinnedPublicKeyBase64.trim() : "";

    if (!BASE64_32_BYTES_RE.test(pinned)) {
      throw new FeedError(`Pinned public key for ${options.kid} is missing or invalid`);
    }

    const { privateKey, publicKeyBase64 } = await importEd25519Seed(options.signingSeedBase64);
    if (publicKeyBase64 !== pinned) {
      // Only the derived *public* key is reported; the seed never appears in logs.
      throw new FeedError(
        `Signing seed derives public key ${publicKeyBase64}, which does not match pinned key for ${options.kid}`,
      );
    }

    const payload = await options.buildPayload(nowSeconds);
    const payloadUtc = parseUtcSeconds(payload.generated_utc);
    if (payloadUtc === null) {
      throw new FeedError(`Invalid payload.generated_utc: ${clipForLog(payload.generated_utc)}`);
    }
    if (payloadUtc - nowSeconds > maxFutureSkew) {
      throw new FeedError("Payload timestamp exceeds allowed future clock skew");
    }
    options.validatePayload(payload, nowSeconds);

    const canonicalBytes = new TextEncoder().encode(canonicalJson(payload));
    const sigBytes = new Uint8Array(await crypto.subtle.sign("Ed25519", privateKey, canonicalBytes));
    const envelope: SignedEnvelope<TPayload> = {
      payload,
      kid: options.kid,
      sig: bytesToBase64(sigBytes),
    };

    // Self-verify before touching KV.
    await verifySignedEnvelope(envelope, { [options.kid]: pinned });

    const existingUtc = await readStoredGeneratedUtc(options.store, options.storageKey);
    if (existingUtc !== null && existingUtc > payloadUtc) {
      throw new FeedError(
        `Stored feed (${formatUtcSeconds(existingUtc)}) is newer than candidate (${payload.generated_utc})`,
      );
    }

    await options.store.put(options.storageKey, JSON.stringify(envelope));
    return { ok: true, generatedUtc: payload.generated_utc };
  } catch (err) {
    return {
      ok: false,
      reason:
        err instanceof FeedError
          ? err.message
          : `unexpected ${err instanceof Error ? err.name : "error"}`,
    };
  }
}
