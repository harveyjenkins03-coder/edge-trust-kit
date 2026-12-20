# Security Policy

## Scope and limitations

- **Ed25519 key material:** `importEd25519Seed` zeroes its temporary seed and PKCS#8 `Uint8Array` buffers immediately after calling `crypto.subtle.importKey`. JavaScript strings remain garbage-collected by the host engine; callers should pass seeds directly from runtime secret bindings (such as Cloudflare Worker secrets) and never persist them in logs or KV.
- **Request classification:** `isBotRequest` and `isBrowserNavigation` reduce automated noise in privacy-first analytics without cookies or IP storage. They are **not** access-control mechanisms and should never be used to gate privileged endpoints.

## Reporting a vulnerability

Please report security issues privately to `harveyjenkins03@gmail.com` with reproduction details rather than opening a public issue.
