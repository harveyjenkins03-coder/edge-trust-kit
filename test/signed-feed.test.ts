import { describe, expect, it } from "vitest";
import { formatUtcSeconds } from "../src/canonical-json.js";
import {
  FeedError,
  fetchJsonBounded,
  generateEd25519Keypair,
  importEd25519Seed,
  refreshSignedFeed,
  verifySignedEnvelope,
  type KeyValueStore,
} from "../src/signed-feed.js";

function createMemoryStore(): KeyValueStore & { data: Map<string, string> } {
  const data = new Map<string, string>();
  return {
    data,
    async get(key) {
      return data.get(key) ?? null;
    },
    async put(key, value) {
      data.set(key, value);
    },
  };
}

interface SamplePayload {
  generated_utc: string;
  items: Array<{ id: string; value: number }>;
}

describe("Ed25519 signed feed", () => {
  it("signs, stores, and verifies a canonical JSON envelope", async () => {
    const { seedBase64, publicKeyBase64 } = await generateEd25519Keypair();
    const store = createMemoryStore();
    const nowMs = Date.parse("2026-12-01T12:00:00Z");

    const res = await refreshSignedFeed<SamplePayload>({
      store,
      storageKey: "feed/current",
      kid: "edge-2026-12",
      signingSeedBase64: seedBase64,
      pinnedPublicKeyBase64: publicKeyBase64,
      nowMs,
      buildPayload: async (now) => ({
        generated_utc: formatUtcSeconds(now),
        items: [{ id: "gpu-a", value: 1.25 }],
      }),
      validatePayload: (p) => {
        if (!p.items.length) throw new FeedError("empty items");
      },
    });

    expect(res).toEqual({ ok: true, generatedUtc: "2026-12-01T12:00:00Z" });
    const stored = JSON.parse(store.data.get("feed/current")!);
    const verified = await verifySignedEnvelope<SamplePayload>(stored, {
      "edge-2026-12": publicKeyBase64,
    });
    expect(verified.items).toEqual([{ id: "gpu-a", value: 1.25 }]);
  });

  it("rejects tampered payloads, wrong kids, and forged signatures", async () => {
    const { seedBase64, publicKeyBase64 } = await generateEd25519Keypair();
    const other = await generateEd25519Keypair();
    const store = createMemoryStore();

    await refreshSignedFeed<SamplePayload>({
      store,
      storageKey: "feed/current",
      kid: "k1",
      signingSeedBase64: seedBase64,
      pinnedPublicKeyBase64: publicKeyBase64,
      nowMs: Date.parse("2026-12-01T12:00:00Z"),
      buildPayload: async (now) => ({
        generated_utc: formatUtcSeconds(now),
        items: [{ id: "a", value: 2 }],
      }),
      validatePayload: () => {},
    });

    const envelope = JSON.parse(store.data.get("feed/current")!);

    // Tampered payload
    await expect(
      verifySignedEnvelope(
        { ...envelope, payload: { ...envelope.payload, items: [{ id: "a", value: 0.01 }] } },
        { k1: publicKeyBase64 },
      ),
    ).rejects.toThrow(FeedError);

    // Wrong key
    await expect(verifySignedEnvelope(envelope, { k1: other.publicKeyBase64 })).rejects.toThrow(
      FeedError,
    );

    // Unknown kid
    await expect(verifySignedEnvelope(envelope, { k2: publicKeyBase64 })).rejects.toThrow(FeedError);
  });

  it("refuses to sign when seed does not match pinned public key and never leaks seed", async () => {
    const k1 = await generateEd25519Keypair();
    const k2 = await generateEd25519Keypair();
    const store = createMemoryStore();

    const res = await refreshSignedFeed<SamplePayload>({
      store,
      storageKey: "feed/current",
      kid: "k1",
      signingSeedBase64: k1.seedBase64,
      pinnedPublicKeyBase64: k2.publicKeyBase64,
      nowMs: Date.parse("2026-12-01T12:00:00Z"),
      buildPayload: async (now) => ({ generated_utc: formatUtcSeconds(now), items: [] }),
      validatePayload: () => {},
    });

    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.reason).not.toContain(k1.seedBase64);
      expect(res.reason).toContain("does not match pinned key");
    }
    expect(store.data.size).toBe(0);
  });

  it("keeps last-known-good feed untouched when validation fails or clock moves backward", async () => {
    const { seedBase64, publicKeyBase64 } = await generateEd25519Keypair();
    const store = createMemoryStore();
    const t2 = Date.parse("2026-12-01T13:00:00Z");
    const t1 = Date.parse("2026-12-01T12:00:00Z");

    const first = await refreshSignedFeed<SamplePayload>({
      store,
      storageKey: "feed/current",
      kid: "k1",
      signingSeedBase64: seedBase64,
      pinnedPublicKeyBase64: publicKeyBase64,
      nowMs: t2,
      buildPayload: async (now) => ({
        generated_utc: formatUtcSeconds(now),
        items: [{ id: "good", value: 3.5 }],
      }),
      validatePayload: () => {},
    });
    expect(first.ok).toBe(true);
    const snapshot = store.data.get("feed/current");

    // Older timestamp must be refused
    const rollback = await refreshSignedFeed<SamplePayload>({
      store,
      storageKey: "feed/current",
      kid: "k1",
      signingSeedBase64: seedBase64,
      pinnedPublicKeyBase64: publicKeyBase64,
      nowMs: t1,
      buildPayload: async (now) => ({
        generated_utc: formatUtcSeconds(now),
        items: [{ id: "stale", value: 99 }],
      }),
      validatePayload: () => {},
    });
    expect(rollback.ok).toBe(false);
    expect(store.data.get("feed/current")).toBe(snapshot);

    // Validation error must preserve snapshot
    const bad = await refreshSignedFeed<SamplePayload>({
      store,
      storageKey: "feed/current",
      kid: "k1",
      signingSeedBase64: seedBase64,
      pinnedPublicKeyBase64: publicKeyBase64,
      nowMs: t2 + 60_000,
      buildPayload: async (now) => ({
        generated_utc: formatUtcSeconds(now),
        items: [],
      }),
      validatePayload: (p) => {
        if (p.items.length === 0) throw new FeedError("no items");
      },
    });
    expect(bad.ok).toBe(false);
    expect(store.data.get("feed/current")).toBe(snapshot);
  });

  it("refuses malformed seeds", async () => {
    await expect(importEd25519Seed("")).rejects.toThrow(FeedError);
    await expect(importEd25519Seed("not-base64")).rejects.toThrow(FeedError);
  });
});

describe("fetchJsonBounded", () => {
  it("enforces HTTPS, manual redirects, byte limits, and object root", async () => {
    const okFetch = async () => new Response(JSON.stringify({ ok: true }), { status: 200 });
    await expect(fetchJsonBounded(okFetch, "src", "http://example.com/a")).rejects.toThrow(
      /HTTPS is required/,
    );

    const redirectFetch = async () =>
      new Response(null, { status: 302, headers: { Location: "https://evil.example" } });
    await expect(fetchJsonBounded(redirectFetch, "src", "https://example.com/a")).rejects.toThrow(
      /redirects are refused/,
    );

    const hugeFetch = async () => new Response(JSON.stringify({ pad: "a".repeat(200) }), { status: 200 });
    await expect(
      fetchJsonBounded(hugeFetch, "src", "https://example.com/a", { maxBytes: 64 }),
    ).rejects.toThrow(/exceeds 64 bytes/);

    const arrayFetch = async () => new Response(JSON.stringify([1, 2, 3]), { status: 200 });
    await expect(fetchJsonBounded(arrayFetch, "src", "https://example.com/a")).rejects.toThrow(
      /JSON object/,
    );

    await expect(fetchJsonBounded(okFetch, "src", "https://example.com/a")).resolves.toEqual({
      ok: true,
    });
  });
});
