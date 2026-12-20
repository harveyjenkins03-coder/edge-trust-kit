/**
 * Cookie-free, privacy-preserving request classification at the edge.
 *
 * Inspects request metadata strictly in memory (never storing IP addresses or
 * User-Agent strings) to distinguish genuine human browser navigations from
 * crawlers, AI fetchers, datacenter automation, spoofed UAs, and speculative
 * prefetch/prerender loads.
 */

const CRAWLER_UA_RE = /bot|crawl|spider|slurp|curl|wget|python-requests|headless|preview/i;
const AUTOMATION_UA_RE =
  /ChatGPT-User|Claude-User|Perplexity-User|meta-externalagent|httpx|aiohttp|Go-http-client|node-fetch|axios|okhttp|scrapy|libwww|^Java\//i;

// Chrome >= 76 and Firefox >= 90 emit `Sec-Fetch-*` on every HTTPS request.
// A client claiming one of these UAs over HTTPS without Fetch Metadata is
// almost certainly a script replaying a browser UA. Safari / iOS browsers are
// deliberately excluded so genuine Apple traffic is never penalised.
const FETCH_METADATA_UA_RE = /(?:Chrome\/(?:7[6-9]|[89]\d|\d{3,})|Firefox\/(?:9\d|\d{3,}))\b/;

/** Common cloud/hosting ASNs whose egress traffic is overwhelmingly automated. */
export const DEFAULT_DATACENTER_ASNS: ReadonlySet<number> = new Set([
  16509, 14618, // AWS
  15169, 396982, // Google / GCP
  8075, // Microsoft / Azure
  14061, // DigitalOcean
  16276, // OVH
  24940, // Hetzner
  63949, // Linode / Akamai
  31898, // Oracle
  45102, // Alibaba
  132203, // Tencent
  13335, // Cloudflare (Workers / WARP egress)
]);

export interface RequestMetadata {
  asn?: number;
  verifiedBot?: boolean;
}

export interface ClassificationOptions {
  datacenterAsns?: ReadonlySet<number>;
}

/** Reads Cloudflare `request.cf` metadata if present, without coupling to CF runtime globals. */
export function extractCfMetadata(request: Request): RequestMetadata {
  const cf = (
    request as Request & {
      cf?: { asn?: unknown; botManagement?: { verifiedBot?: unknown } };
    }
  ).cf;
  const meta: RequestMetadata = {};
  if (typeof cf?.asn === "number") meta.asn = cf.asn;
  if (typeof cf?.botManagement?.verifiedBot === "boolean") {
    meta.verifiedBot = cf.botManagement.verifiedBot;
  }
  return meta;
}

/** True when the request originates from a bot, AI fetcher, HTTP library, or datacenter ASN. */
export function isBotRequest(
  request: Request,
  meta: RequestMetadata = extractCfMetadata(request),
  options: ClassificationOptions = {},
): boolean {
  const asns = options.datacenterAsns ?? DEFAULT_DATACENTER_ASNS;
  if (meta.asn !== undefined && asns.has(meta.asn)) return true;
  if (meta.verifiedBot === true) return true;
  const ua = request.headers.get("user-agent") ?? "";
  return ua.trim() === "" || CRAWLER_UA_RE.test(ua) || AUTOMATION_UA_RE.test(ua);
}

/**
 * True when the request looks like a top-level document navigation rather than
 * a subresource fetch or a script spoofing a modern Chrome/Firefox User-Agent.
 */
export function isBrowserNavigation(request: Request): boolean {
  const mode = request.headers.get("sec-fetch-mode");
  const dest = request.headers.get("sec-fetch-dest");
  if (mode !== null && mode !== "navigate") return false;
  if (dest !== null && dest !== "document") return false;
  if (mode !== null) return true;
  try {
    if (new URL(request.url).protocol !== "https:") return true;
  } catch {
    return false;
  }
  return !FETCH_METADATA_UA_RE.test(request.headers.get("user-agent") ?? "");
}

/**
 * True for browser speculative loads (prefetch or prerender via `Sec-Purpose`,
 * `Purpose`, or Firefox `X-Moz`), which must not be counted as user clicks.
 */
export function isSpeculativeLoad(request: Request): boolean {
  const h = request.headers;
  const combined = `${h.get("sec-purpose") ?? ""},${h.get("purpose") ?? ""},${h.get("x-moz") ?? ""}`.toLowerCase();
  return /(^|[,;\s])(prefetch|prerender)\b/.test(combined);
}

/**
 * Combined privacy-first decision: should this request be recorded as a genuine visit?
 * Only `GET` navigations from non-bot, non-speculative browsers return `true`.
 */
export function shouldCountVisit(
  request: Request,
  meta: RequestMetadata = extractCfMetadata(request),
  options: ClassificationOptions = {},
): boolean {
  return (
    request.method === "GET" &&
    !isSpeculativeLoad(request) &&
    !isBotRequest(request, meta, options) &&
    isBrowserNavigation(request)
  );
}
