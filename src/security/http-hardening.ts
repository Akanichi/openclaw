/**
 * HTTP Security Hardening Middleware & Utilities
 *
 * Provides security headers, rate limiting, and CORS configuration
 * for all HTTP servers in the OpenClaw gateway.
 *
 * SECURITY: These should be applied to all HTTP endpoints.
 */

import type { IncomingMessage, ServerResponse } from "node:http";

// ─── Security Headers ────────────────────────────────────────────────────────

/**
 * Apply a comprehensive set of security headers to HTTP responses.
 * Should be called early in every HTTP handler.
 */
export function applySecurityHeaders(res: ServerResponse): void {
  // Prevent clickjacking
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Content-Security-Policy", "frame-ancestors 'none'");

  // Prevent MIME-type sniffing
  res.setHeader("X-Content-Type-Options", "nosniff");

  // Prevent XSS (legacy header, still useful for older browsers)
  res.setHeader("X-XSS-Protection", "1; mode=block");

  // Control referrer information
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");

  // Prevent caching of sensitive API responses by default
  res.setHeader("Cache-Control", "no-store");

  // Restrict browser features
  res.setHeader(
    "Permissions-Policy",
    "camera=(), microphone=(), geolocation=(), payment=()",
  );
}

/**
 * Apply HSTS (HTTP Strict Transport Security) headers.
 * Only call this when TLS is enabled.
 */
export function applyHstsHeaders(res: ServerResponse): void {
  res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
}

// ─── Rate Limiting ───────────────────────────────────────────────────────────

export type RateLimitConfig = {
  /** Maximum number of requests allowed within the window. */
  maxRequests: number;
  /** Window duration in milliseconds. */
  windowMs: number;
};

type RateLimitEntry = {
  count: number;
  resetAt: number;
};

/**
 * Simple in-memory IP-based rate limiter.
 *
 * For production deployments behind a reverse proxy, use a proper
 * distributed rate limiter (e.g., Redis-backed). This provides
 * basic protection against brute-force and simple DoS.
 */
export class RateLimiter {
  private readonly store = new Map<string, RateLimitEntry>();
  private readonly config: RateLimitConfig;
  private cleanupTimer: ReturnType<typeof setInterval> | null = null;

  constructor(config: RateLimitConfig) {
    this.config = config;
    // Clean up stale entries periodically
    this.cleanupTimer = setInterval(() => this.cleanup(), config.windowMs * 2);
    this.cleanupTimer.unref();
  }

  /**
   * Check if a request from the given IP should be allowed.
   * Returns true if allowed, false if rate-limited.
   */
  check(ip: string): boolean {
    const now = Date.now();
    const entry = this.store.get(ip);

    if (!entry || now >= entry.resetAt) {
      this.store.set(ip, { count: 1, resetAt: now + this.config.windowMs });
      return true;
    }

    entry.count += 1;
    return entry.count <= this.config.maxRequests;
  }

  /**
   * Get remaining requests for the given IP.
   */
  remaining(ip: string): number {
    const entry = this.store.get(ip);
    if (!entry || Date.now() >= entry.resetAt) {
      return this.config.maxRequests;
    }
    return Math.max(0, this.config.maxRequests - entry.count);
  }

  /**
   * Apply rate limit headers to the response and optionally reject.
   * Returns true if the request is rate-limited (caller should stop processing).
   */
  applyOrReject(req: IncomingMessage, res: ServerResponse): boolean {
    const ip = resolveClientIp(req);
    const allowed = this.check(ip);

    res.setHeader("X-RateLimit-Limit", String(this.config.maxRequests));
    res.setHeader("X-RateLimit-Remaining", String(this.remaining(ip)));

    if (!allowed) {
      res.statusCode = 429;
      res.setHeader("Content-Type", "text/plain; charset=utf-8");
      res.setHeader("Retry-After", String(Math.ceil(this.config.windowMs / 1000)));
      res.end("Too Many Requests");
      return true;
    }

    return false;
  }

  private cleanup(): void {
    const now = Date.now();
    for (const [key, entry] of this.store) {
      if (now >= entry.resetAt) {
        this.store.delete(key);
      }
    }
  }

  destroy(): void {
    if (this.cleanupTimer) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = null;
    }
    this.store.clear();
  }
}

// ─── CORS ────────────────────────────────────────────────────────────────────

export type CorsConfig = {
  /** Allowed origins. Use ["*"] for open (not recommended for authenticated APIs). */
  allowedOrigins: string[];
  /** Allowed HTTP methods. */
  allowedMethods: string[];
  /** Allowed request headers. */
  allowedHeaders: string[];
  /** Whether to allow credentials (cookies, auth headers). */
  allowCredentials: boolean;
  /** Max age for preflight cache (seconds). */
  maxAge: number;
};

const DEFAULT_CORS_CONFIG: CorsConfig = {
  allowedOrigins: [], // No cross-origin by default (restrictive)
  allowedMethods: ["GET", "POST", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization", "X-OpenClaw-Token", "X-Requested-With"],
  allowCredentials: false,
  maxAge: 600, // 10 minutes
};

/**
 * Apply CORS headers to the response.
 * Returns true if the request was a preflight OPTIONS request (caller should stop).
 */
export function applyCors(
  req: IncomingMessage,
  res: ServerResponse,
  config: Partial<CorsConfig> = {},
): boolean {
  const cors = { ...DEFAULT_CORS_CONFIG, ...config };
  const origin = req.headers.origin;

  if (!origin) {
    // Not a CORS request
    return req.method === "OPTIONS";
  }

  const isAllowed =
    cors.allowedOrigins.length === 0
      ? isLoopbackOrigin(origin)
      : cors.allowedOrigins.includes("*") || cors.allowedOrigins.includes(origin);

  if (isAllowed) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    if (cors.allowCredentials) {
      res.setHeader("Access-Control-Allow-Credentials", "true");
    }
    res.setHeader("Vary", "Origin");
  }

  if (req.method === "OPTIONS") {
    // Preflight
    res.setHeader("Access-Control-Allow-Methods", cors.allowedMethods.join(", "));
    res.setHeader("Access-Control-Allow-Headers", cors.allowedHeaders.join(", "));
    res.setHeader("Access-Control-Max-Age", String(cors.maxAge));
    res.statusCode = 204;
    res.end();
    return true;
  }

  return false;
}

// ─── Input Validation ────────────────────────────────────────────────────────

/**
 * Validate and sanitize a file path to prevent path traversal.
 * Returns null if the path is unsafe.
 */
export function sanitizePath(userInput: string): string | null {
  if (!userInput || typeof userInput !== "string") {
    return null;
  }

  // Reject null bytes
  if (userInput.includes("\0")) {
    return null;
  }

  // Reject path traversal patterns
  const normalized = userInput.replace(/\\/g, "/");
  if (
    normalized.includes("../") ||
    normalized.includes("/..") ||
    normalized === ".." ||
    normalized.startsWith("/")
  ) {
    return null;
  }

  // Reject shell metacharacters that could be dangerous
  if (/[`$|;&<>{}()!#]/.test(userInput)) {
    return null;
  }

  return userInput;
}

/**
 * Validate that a binary name is safe for shell execution.
 * Rejects names with path separators, shell metacharacters, etc.
 */
export function isSafeBinaryName(name: string): boolean {
  if (!name || typeof name !== "string") {
    return false;
  }
  // Only allow alphanumeric, hyphens, underscores, dots, and (on Windows) .exe
  return /^[a-zA-Z0-9._-]+$/.test(name);
}

// ─── Utilities ───────────────────────────────────────────────────────────────

function resolveClientIp(req: IncomingMessage): string {
  return req.socket?.remoteAddress ?? "unknown";
}

function isLoopbackOrigin(origin: string): boolean {
  try {
    const url = new URL(origin);
    const hostname = url.hostname;
    return (
      hostname === "localhost" ||
      hostname === "127.0.0.1" ||
      hostname === "::1" ||
      hostname === "[::1]"
    );
  } catch {
    return false;
  }
}

/**
 * Safely parse JSON with protection against prototype pollution.
 * Returns the parsed value or null on failure.
 */
export function safeJsonParse(input: string): unknown {
  try {
    const parsed = JSON.parse(input);
    // Basic prototype pollution protection
    if (parsed && typeof parsed === "object") {
      removeProtoPollution(parsed);
    }
    return parsed;
  } catch {
    return null;
  }
}

function removeProtoPollution(obj: Record<string, unknown>): void {
  if (Array.isArray(obj)) {
    for (const item of obj) {
      if (item && typeof item === "object") {
        removeProtoPollution(item as Record<string, unknown>);
      }
    }
    return;
  }
  // Remove dangerous keys
  delete obj["__proto__"];
  delete obj["constructor"];
  delete obj["prototype"];
  for (const value of Object.values(obj)) {
    if (value && typeof value === "object") {
      removeProtoPollution(value as Record<string, unknown>);
    }
  }
}
