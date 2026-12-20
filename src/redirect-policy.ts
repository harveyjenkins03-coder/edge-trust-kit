/**
 * Fail-safe, cookie-free HTTPS redirect policy.
 *
 * Guarantees:
 * - Never forwards untrusted incoming query parameters.
 * - Rejects non-HTTPS targets (`http:`, `javascript:`, `data:`, malformed URLs).
 * - Falls back gracefully to a per-route HTTPS fallback or neutral HTTPS page
 *   when a route is missing, paused, private, expired, or storage is unavailable.
 * - Emits privacy-hardened headers with zero cookies and zero caching.
 */

export const SLUG_RE = /^[a-z0-9-]{1,64}$/;
export const TAG_RE = /^[A-Za-z0-9_-]{1,32}$/;

export const HARDENED_REDIRECT_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "Cache-Control": "private, no-store",
  "X-Robots-Tag": "noindex, nofollow",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "X-Content-Type-Options": "nosniff",
});

export interface RouteRecord {
  slug: string;
  destinationUrl: string;
  status: "ACTIVE" | "PAUSED" | "RETIRED" | string;
  visibility: "PUBLIC" | "PRIVATE" | string;
  expiresAt: string | null;
  fallbackUrl: string | null;
}

export type RedirectOutcome = "REDIRECT" | "FALLBACK";

export interface RedirectDecision {
  location: string;
  outcome: RedirectOutcome;
}

/** Strictly validates that a URL parses cleanly and uses `https:`. */
export function isHttpsUrl(candidate: string | null | undefined): candidate is string {
  if (!candidate) return false;
  try {
    const parsed = new URL(candidate);
    return parsed.protocol === "https:" && parsed.hostname.length > 0;
  } catch {
    return false;
  }
}

/** Validates a URL slug against `[a-z0-9-]{1,64}`. */
export function isValidSlug(slug: string): boolean {
  return SLUG_RE.test(slug);
}

/** Validates an optional campaign/source tag against `[A-Za-z0-9_-]{1,32}`. */
export function sanitizeTag(value: string | null): string | null {
  return value !== null && TAG_RE.test(value) ? value : null;
}

/** Pure decision function resolving a route record to an HTTPS destination or fallback. */
export function decideRedirect(
  route: RouteRecord | null,
  neutralFallbackUrl: string,
  now: Date = new Date(),
): RedirectDecision {
  if (!isHttpsUrl(neutralFallbackUrl)) {
    throw new RangeError("neutralFallbackUrl must be a valid https:// URL");
  }
  const notExpired =
    route?.expiresAt === null ||
    (route?.expiresAt !== undefined && Number.isFinite(Date.parse(route.expiresAt)) && Date.parse(route.expiresAt) > now.getTime());

  if (
    route !== null &&
    route.status === "ACTIVE" &&
    route.visibility === "PUBLIC" &&
    notExpired &&
    isHttpsUrl(route.destinationUrl)
  ) {
    return { location: route.destinationUrl, outcome: "REDIRECT" };
  }

  return {
    location: isHttpsUrl(route?.fallbackUrl) ? route.fallbackUrl : neutralFallbackUrl,
    outcome: "FALLBACK",
  };
}

/** Builds a hardened, cookie-free HTTP response for edge redirectors. */
export function hardenedResponse(status: number, extraHeaders: Record<string, string> = {}): Response {
  return new Response(null, {
    status,
    headers: {
      ...HARDENED_REDIRECT_HEADERS,
      ...extraHeaders,
    },
  });
}
