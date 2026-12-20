import { describe, expect, it } from "vitest";
import {
  isBotRequest,
  isBrowserNavigation,
  isSpeculativeLoad,
  shouldCountVisit,
} from "../src/request-classifier.js";
import {
  decideRedirect,
  hardenedResponse,
  isHttpsUrl,
  isValidSlug,
  sanitizeTag,
  type RouteRecord,
} from "../src/redirect-policy.js";

const CHROME_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const SAFARI_UA =
  "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1";

describe("request-classifier", () => {
  it("counts a genuine Chrome navigation from a residential ASN", () => {
    const req = new Request("https://example.com/go/demo", {
      method: "GET",
      headers: {
        "User-Agent": CHROME_UA,
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Dest": "document",
      },
    });
    expect(shouldCountVisit(req, { asn: 2856 })).toBe(true);
  });

  it("spares Safari / iOS browsers that omit Sec-Fetch-* headers", () => {
    const req = new Request("https://example.com/go/demo", {
      method: "GET",
      headers: { "User-Agent": SAFARI_UA },
    });
    expect(isBrowserNavigation(req)).toBe(true);
    expect(shouldCountVisit(req, { asn: 2856 })).toBe(true);
  });

  it("rejects spoofed modern Chrome UA missing Fetch Metadata over HTTPS", () => {
    const req = new Request("https://example.com/go/demo", {
      method: "GET",
      headers: { "User-Agent": CHROME_UA },
    });
    expect(isBrowserNavigation(req)).toBe(false);
    expect(shouldCountVisit(req, { asn: 2856 })).toBe(false);
  });

  it("rejects datacenter ASNs, crawlers, AI fetchers, and speculative loads", () => {
    const awsReq = new Request("https://example.com/go/demo", {
      headers: {
        "User-Agent": CHROME_UA,
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Dest": "document",
      },
    });
    expect(isBotRequest(awsReq, { asn: 16509 })).toBe(true);

    const aiReq = new Request("https://example.com/go/demo", {
      headers: { "User-Agent": "Claude-User/1.0" },
    });
    expect(isBotRequest(aiReq, { asn: 2856 })).toBe(true);

    const prefetchReq = new Request("https://example.com/go/demo", {
      headers: {
        "User-Agent": CHROME_UA,
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Dest": "document",
        "Sec-Purpose": "prefetch;anonymous-client-ip",
      },
    });
    expect(isSpeculativeLoad(prefetchReq)).toBe(true);
    expect(shouldCountVisit(prefetchReq, { asn: 2856 })).toBe(false);

    const headReq = new Request("https://example.com/go/demo", {
      method: "HEAD",
      headers: {
        "User-Agent": CHROME_UA,
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Dest": "document",
      },
    });
    expect(shouldCountVisit(headReq, { asn: 2856 })).toBe(false);
  });
});

describe("redirect-policy", () => {
  const neutral = "https://example.com/directory";
  const now = new Date("2026-12-01T12:00:00Z");

  const activeRoute: RouteRecord = {
    slug: "docs",
    destinationUrl: "https://target.example/docs",
    status: "ACTIVE",
    visibility: "PUBLIC",
    expiresAt: "2027-01-01T00:00:00Z",
    fallbackUrl: "https://example.com/docs-fallback",
  };

  it("redirects active public non-expired HTTPS routes", () => {
    expect(decideRedirect(activeRoute, neutral, now)).toEqual({
      location: "https://target.example/docs",
      outcome: "REDIRECT",
    });
  });

  it("falls back safely on paused, private, expired, missing, or non-HTTPS destinations", () => {
    expect(decideRedirect({ ...activeRoute, status: "PAUSED" }, neutral, now)).toEqual({
      location: "https://example.com/docs-fallback",
      outcome: "FALLBACK",
    });
    expect(decideRedirect({ ...activeRoute, visibility: "PRIVATE" }, neutral, now).outcome).toBe(
      "FALLBACK",
    );
    expect(
      decideRedirect({ ...activeRoute, expiresAt: "2026-11-01T00:00:00Z" }, neutral, now).outcome,
    ).toBe("FALLBACK");
    expect(
      decideRedirect({ ...activeRoute, destinationUrl: "javascript:alert(1)" }, neutral, now),
    ).toEqual({
      location: "https://example.com/docs-fallback",
      outcome: "FALLBACK",
    });
    expect(
      decideRedirect({ ...activeRoute, destinationUrl: "http://insecure.example", fallbackUrl: null }, neutral, now),
    ).toEqual({
      location: neutral,
      outcome: "FALLBACK",
    });
    expect(decideRedirect(null, neutral, now)).toEqual({
      location: neutral,
      outcome: "FALLBACK",
    });
  });

  it("validates slugs, tags, HTTPS URLs, and emits cookie-free hardened headers", () => {
    expect(isValidSlug("cloud-gpu-01")).toBe(true);
    expect(isValidSlug("../etc/passwd")).toBe(false);
    expect(sanitizeTag("vid_42-a")).toBe("vid_42-a");
    expect(sanitizeTag("bad tag!")).toBeNull();
    expect(isHttpsUrl("https://example.com/ok")).toBe(true);
    expect(isHttpsUrl("http://example.com/no")).toBe(false);
    expect(isHttpsUrl("data:text/html,hi")).toBe(false);

    const res = hardenedResponse(302, { Location: "https://target.example/docs" });
    expect(res.status).toBe(302);
    expect(res.headers.get("Set-Cookie")).toBeNull();
    expect(res.headers.get("Cache-Control")).toBe("private, no-store");
    expect(res.headers.get("X-Robots-Tag")).toBe("noindex, nofollow");
  });
});
