# edge-trust-kit

[![CI](https://github.com/harveyjenkins03-coder/edge-trust-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/harveyjenkins03-coder/edge-trust-kit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-runtime-dependency TypeScript primitives for fail-closed, privacy-preserving edge runtimes (Cloudflare Workers, Deno, Node 20+, and browsers via WebCrypto).

Extracted from production edge workers to solve two recurring problems cleanly:
1. **Serving signed, tamper-evident JSON feeds from the edge** without risking key-rotation outages, silent upstream corruption, or clock-rollback overwrites.
2. **Routing and measuring edge redirects without cookies, IP storage, or User-Agent logging** while filtering datacenter egress, crawlers, AI fetchers, spoofed browser UAs, and speculative prefetch loads.

---

## Modules

| Module | What it provides |
|---|---|
| `canonical-json.ts` | Deterministic key-sorted JSON (`canonicalJson`), exact IEEE-754 half-to-even rounding (`roundHalfToEven`) matching Python `round(x, n)`, strict UTC parsing, and safe log clipping |
| `signed-feed.ts` | WebCrypto Ed25519 PKCS#8 seed import with buffer zeroing, pinned-public-key preflight, self-verification before KV write, monotonic last-known-good protection, and bounded HTTPS-only JSON fetch (`redirect: "manual"`, byte cap, fatal UTF-8) |
| `request-classifier.ts` | In-memory, cookie-free visit classification: datacenter ASN filtering, bot/AI-fetcher matching, `Sec-Fetch-*` spoofing detection (sparing Safari/iOS), and `Sec-Purpose`/`X-Moz` speculative load filtering |
| `redirect-policy.ts` | Pure HTTPS-only redirect decision engine with status/visibility/expiry checks, graceful fallback, strict slug/tag validation, and privacy-hardened response headers |

---

## Quick start

```bash
npm install
npm run typecheck
npm test
npm run build
```

### Signed edge feed (refresh + verify)

```ts
import {
  formatUtcSeconds,
  generateEd25519Keypair,
  refreshSignedFeed,
  verifySignedEnvelope,
} from "edge-trust-kit";

const { seedBase64, publicKeyBase64 } = await generateEd25519Keypair();

const result = await refreshSignedFeed({
  store: kvNamespace,
  storageKey: "feed/current",
  kid: "edge-2026-12",
  signingSeedBase64: seedBase64,
  pinnedPublicKeyBase64: publicKeyBase64,
  buildPayload: async (now) => ({
    generated_utc: formatUtcSeconds(now),
    prices: [{ id: "item-a", usd: 1.25 }],
  }),
  validatePayload: (payload) => {
    if (payload.prices.length === 0) throw new Error("empty feed");
  },
});

// Client or edge verification against pinned public keys:
const raw = await kvNamespace.get("feed/current");
const verified = await verifySignedEnvelope(JSON.parse(raw!), {
  "edge-2026-12": publicKeyBase64,
});
```

### Cookie-free edge redirector

```ts
import { decideRedirect, hardenedResponse, shouldCountVisit } from "edge-trust-kit";

const decision = decideRedirect(routeRecord, "https://example.com/directory", new Date());
if (shouldCountVisit(request)) {
  // Log aggregate count only — no cookies, no IP, no User-Agent stored.
}
return hardenedResponse(302, { Location: decision.location });
```

See [`examples/worker.ts`](examples/worker.ts) for a complete Worker handler and [`ARCHITECTURE.md`](ARCHITECTURE.md) for the security invariants and threat model.

---

## Security guarantees & non-goals

- **Fail-closed key pinning:** `refreshSignedFeed` refuses to sign if `signingSeedBase64` does not derive the exact `pinnedPublicKeyBase64`, preventing broken key rotations from overwriting a valid cached feed.
- **No secret leakage in logs:** Error messages never include seed bytes or base64 seed strings, and untrusted upstream values are clipped before logging.
- **Last-known-good monotonicity:** Upstream HTTP errors, 3xx redirects, oversized responses, validation failures, or backward timestamps leave the existing KV entry untouched.
- **Non-goals:** `request-classifier` is a measurement heuristic, not an authentication barrier or DDoS mitigation layer. See [`SECURITY.md`](SECURITY.md).

## License

MIT — see [`LICENSE`](LICENSE).
