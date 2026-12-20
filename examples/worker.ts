/**
 * Minimal Cloudflare Worker example wiring `edge-trust-kit` for a cookie-free
 * redirector and Ed25519-signed KV feed verifier.
 */
import {
  decideRedirect,
  hardenedResponse,
  isValidSlug,
  sanitizeTag,
  shouldCountVisit,
  verifySignedEnvelope,
  type RouteRecord,
} from "../src/index.js";

export interface DemoEnv {
  NEUTRAL_FALLBACK_URL: string;
  FEED_PUBLIC_KEY: string;
  getRoute: (slug: string) => Promise<RouteRecord | null>;
  recordVisit: (slug: string, outcome: string, tag: string | null) => Promise<void>;
  getRawFeed: () => Promise<string | null>;
}

export async function handleRequest(request: Request, env: DemoEnv): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return hardenedResponse(405, { Allow: "GET, HEAD" });
  }

  const url = new URL(request.url);

  if (url.pathname === "/feed.json") {
    const raw = await env.getRawFeed();
    if (!raw) return new Response(JSON.stringify({ error: "unavailable" }), { status: 503 });
    // Verify integrity before serving (or verify client-side with the same helper).
    await verifySignedEnvelope(JSON.parse(raw), { "edge-v1": env.FEED_PUBLIC_KEY });
    return new Response(request.method === "HEAD" ? null : raw, {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "public, max-age=60",
        "X-Content-Type-Options": "nosniff",
      },
    });
  }

  const match = /^\/go\/([^/]+)$/.exec(url.pathname);
  if (!match?.[1] || !isValidSlug(match[1])) {
    return hardenedResponse(404);
  }

  const slug = match[1];
  let route: RouteRecord | null = null;
  try {
    route = await env.getRoute(slug);
  } catch {
    route = null;
  }

  const decision = decideRedirect(route, env.NEUTRAL_FALLBACK_URL, new Date());
  if (shouldCountVisit(request)) {
    const tag = sanitizeTag(url.searchParams.get("tag"));
    await env.recordVisit(slug, decision.outcome, tag).catch(() => {});
  }

  return hardenedResponse(302, { Location: decision.location });
}
