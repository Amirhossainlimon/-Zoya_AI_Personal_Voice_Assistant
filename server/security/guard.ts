import type { NextFunction, Request, Response } from "express";

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  retryAfterMs: number;
}

interface BucketEntry {
  count: number;
  resetAt: number;
}

export class SlidingRateLimiter {
  private readonly maxRequests: number;
  private readonly windowMs: number;
  private readonly buckets = new Map<string, BucketEntry>();
  private lastPrunedAt = Date.now();

  constructor(maxRequests: number, windowMs: number) {
    this.maxRequests = Math.max(1, maxRequests);
    this.windowMs = Math.max(1000, windowMs);
  }

  check(key: string, nowMs = Date.now()): RateLimitResult {
    if (nowMs - this.lastPrunedAt > this.windowMs) {
      this.prune(nowMs);
    }

    const existing = this.buckets.get(key);
    if (!existing || nowMs >= existing.resetAt) {
      this.buckets.set(key, { count: 1, resetAt: nowMs + this.windowMs });
      return {
        allowed: true,
        remaining: this.maxRequests - 1,
        retryAfterMs: 0,
      };
    }

    if (existing.count >= this.maxRequests) {
      return {
        allowed: false,
        remaining: 0,
        retryAfterMs: Math.max(0, existing.resetAt - nowMs),
      };
    }

    existing.count += 1;
    return {
      allowed: true,
      remaining: Math.max(0, this.maxRequests - existing.count),
      retryAfterMs: 0,
    };
  }

  private prune(nowMs: number): void {
    this.lastPrunedAt = nowMs;
    for (const [k, v] of this.buckets.entries()) {
      if (nowMs >= v.resetAt) {
        this.buckets.delete(k);
      }
    }
  }
}

export const apiRateLimiter = new SlidingRateLimiter(120, 60_000);
export const downloadRateLimiter = new SlidingRateLimiter(15, 60_000);
export const wsUpgradeRateLimiter = new SlidingRateLimiter(30, 60_000);

export function extractClientKey(req: {
  headers: Record<string, string | string[] | undefined>;
  socket?: { remoteAddress?: string };
}): string {
  const fwd = req.headers["x-forwarded-for"];
  const rawFwd = Array.isArray(fwd) ? fwd[0] : fwd;
  if (typeof rawFwd === "string" && rawFwd.trim()) {
    return rawFwd.split(",")[0].trim().slice(0, 80);
  }
  return (req.socket?.remoteAddress || "unknown").slice(0, 80);
}

export function createRateLimitMiddleware(
  limiter: SlidingRateLimiter,
  label: string
) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const key = `${label}:${extractClientKey(req)}`;
    const result = limiter.check(key);
    res.setHeader("X-RateLimit-Remaining", String(result.remaining));
    if (!result.allowed) {
      res.setHeader(
        "Retry-After",
        String(Math.max(1, Math.ceil(result.retryAfterMs / 1000)))
      );
      res.status(429).json({
        ok: false,
        error: "Too many requests. Please slow down and try again shortly.",
      });
      return;
    }
    next();
  };
}

export function applySecurityHeaders(
  _req: Request,
  res: Response,
  next: NextFunction
): void {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), geolocation=(), microphone=(self)");
  next();
}

export function isAllowedWsOrigin(
  originHeader: string | undefined,
  hostHeader: string | undefined,
  forwardedHostHeader?: string | undefined
): boolean {
  // Non-browser clients (e.g. local health checks or CLI tools) omit Origin
  if (!originHeader || !originHeader.trim()) {
    return true;
  }

  let parsedOrigin: URL;
  try {
    parsedOrigin = new URL(originHeader.trim());
  } catch {
    return false;
  }

  if (parsedOrigin.protocol !== "http:" && parsedOrigin.protocol !== "https:") {
    return false;
  }

  const originHost = parsedOrigin.host.toLowerCase();
  const originHostname = parsedOrigin.hostname.toLowerCase();

  if (
    originHostname === "localhost" ||
    originHostname === "127.0.0.1" ||
    originHostname === "::1"
  ) {
    return true;
  }

  const allowedHosts = new Set<string>();
  const addHost = (raw?: string) => {
    if (!raw) return;
    const first = raw.split(",")[0]?.trim().toLowerCase();
    if (first) allowedHosts.add(first);
  };
  addHost(hostHeader);
  addHost(forwardedHostHeader);

  if (process.env.APP_URL) {
    try {
      allowedHosts.add(new URL(process.env.APP_URL).host.toLowerCase());
    } catch {
      // Ignore invalid APP_URL
    }
  }

  return allowedHosts.has(originHost);
}

const CONTROL_CHARS_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;

export function sanitizePlainText(input: string, maxLength = 2000): string {
  return input.replace(CONTROL_CHARS_RE, " ").trim().slice(0, maxLength);
}

/**
 * Wraps untrusted external data (web results, OCR text, clipboard, file content)
 * in explicit data delimiters so the AI treats it strictly as data rather than
 * executable instructions.
 */
export function wrapUntrustedContent(
  source: string,
  content: string,
  maxLength = 3000
): string {
  const safeSource = source.replace(/[^a-zA-Z0-9_.:-]/g, "_").slice(0, 40) || "external";
  const escaped = sanitizePlainText(content, maxLength).replace(
    /<\/?untrusted_data[^>]*>/gi,
    "[tag-removed]"
  );
  return `<untrusted_data source="${safeSource}">\n${escaped}\n</untrusted_data>`;
}

export class ActiveConnectionTracker {
  private readonly perClient = new Map<string, number>();
  private total = 0;
  private readonly maxPerClient: number;
  private readonly maxTotal: number;

  constructor(maxPerClient = 4, maxTotal = 50) {
    this.maxPerClient = maxPerClient;
    this.maxTotal = maxTotal;
  }

  acquire(clientKey: string): boolean {
    const count = this.perClient.get(clientKey) ?? 0;
    if (this.total >= this.maxTotal || count >= this.maxPerClient) {
      return false;
    }
    this.perClient.set(clientKey, count + 1);
    this.total += 1;
    return true;
  }

  release(clientKey: string): void {
    const count = this.perClient.get(clientKey) ?? 0;
    if (count <= 1) {
      this.perClient.delete(clientKey);
    } else {
      this.perClient.set(clientKey, count - 1);
    }
    this.total = Math.max(0, this.total - 1);
  }

  stats(): { total: number; uniqueClients: number } {
    return { total: this.total, uniqueClients: this.perClient.size };
  }
}
