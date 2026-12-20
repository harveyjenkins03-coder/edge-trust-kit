# Architecture

`edge-trust-kit` is structured as four pure, runtime-neutral TypeScript modules with zero runtime dependencies. All cryptographic operations use standard WebCrypto (`crypto.subtle`), so the same code runs unchanged in Cloudflare Workers, Node 20+, Deno, and browsers.

## Data flow: Signed edge feed

```mermaid
flowchart LR
    U["Upstream HTTPS API"] -->|"redirect: manual<br/>byte cap + timeout"| F["fetchJsonBounded"]
    F --> V["Schema & clock-skew<br/>validation"]
    V --> C["canonicalJson(payload)"]
    S["Ed25519 seed"] -->|"PKCS#8 + pin check<br/>zero temp buffers"| SIG["WebCrypto Ed25519 sign"]
    C --> SIG
    SIG --> SV["Self-verify against<br/>pinned public key"]
    SV --> M["Monotonicity check<br/>candidate >= stored"]
    M -->|"all checks pass"| KV["KV put {payload, kid, sig}"]
    M -.->|"any failure"| LKG["Keep last-known-good"]
```

## Key invariants

1. **Cross-runtime signature parity:** `canonicalJson` sorts object keys lexicographically and strips whitespace, matching Python's `json.dumps(obj, sort_keys=True, separators=(",", ":"))`. `roundHalfToEven` matches Python's `round(x, n)` on exact IEEE-754 doubles.
2. **Pin-before-sign:** Importing an Ed25519 seed immediately derives the raw public key and compares it against the pinned public key. A rotated seed with an un-updated pin fails closed rather than publishing an unverifiable feed.
3. **Zero PII retention in routing:** `isBotRequest`, `isBrowserNavigation`, and `isSpeculativeLoad` inspect request headers and ASN numbers strictly in memory. The redirector sets `Cache-Control: private, no-store`, `X-Robots-Tag: noindex, nofollow`, and never emits `Set-Cookie`.
4. **Scheme safety:** `decideRedirect` rejects `http:`, `javascript:`, `data:`, and malformed URLs on both route targets and fallbacks, ensuring open-redirect and XSS vectors cannot pass through storage corruption.
