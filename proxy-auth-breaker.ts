/**
 * Bounded circuit breaker for upstream proxy authentication failures (HTTP 407,
 * SOCKS5 RFC 1929 auth failure, and Mihomo `HTTP need auth` warnings).
 *
 * Without a breaker, a profile with wrong proxy credentials causes browsers
 * (page retries, OCSP, telemetry, background updates) to hammer the upstream
 * proxy with dozens of failing CONNECT/HTTP requests per second and flood the
 * application log. After `failureThreshold` consecutive auth failures, the
 * breaker opens for `cooldownMs` (backing off up to `maxCooldownMs`), locally
 * short-circuiting incoming requests with HTTP 502 (never 407, so browsers do
 * not loop auth challenges) until a single half-open probe succeeds.
 */

export type ProxyAuthBreakerState = "closed" | "open" | "half_open";

export interface ProxyAuthBreakerOptions {
  /** Consecutive auth failures before tripping open (default: 3). */
  failureThreshold?: number;
  /** Initial open-circuit cooldown in milliseconds (default: 30_000). */
  cooldownMs?: number;
  /** Maximum exponential-backoff cooldown in milliseconds (default: 120_000). */
  maxCooldownMs?: number;
  /** Clock source (injectable for deterministic tests). */
  now?: () => number;
  /** Optional log sink (never receives credentials). */
  log?: (msg: string) => void;
}

export interface ProxyAuthBreakerSnapshot {
  state: ProxyAuthBreakerState;
  consecutiveFailures: number;
  openUntil: number;
  suppressed: number;
  currentCooldownMs: number;
}

export const DEFAULT_AUTH_FAILURE_THRESHOLD = 3;
export const DEFAULT_AUTH_COOLDOWN_MS = 30_000;
export const DEFAULT_AUTH_MAX_COOLDOWN_MS = 120_000;

function http502Response(body: string): string {
  const byteLength = Buffer.byteLength(body, "utf8");
  return (
    "HTTP/1.1 502 Bad Gateway\r\n" +
    "Content-Type: text/plain; charset=utf-8\r\n" +
    "Connection: close\r\n" +
    `Content-Length: ${byteLength}\r\n` +
    "\r\n" +
    body
  );
}

export const PROXY_AUTH_CIRCUIT_OPEN_RESPONSE = http502Response(
  "Upstream proxy authentication failed (circuit open)",
);

export const PROXY_AUTH_FAILED_RESPONSE = http502Response(
  "Upstream proxy authentication failed",
);

const HTTP_407_STATUS_RE = /^HTTP\/\d(?:\.\d)?\s+407(?:\s|$)/i;
const SOCKS5_AUTH_ERROR_RE = /SOCKS5 proxy (?:authentication failed|rejected all authentication methods|refused required username\/password authentication)/i;
const MIHOMO_AUTH_FAILURE_RE = /HTTP need auth|\b407\s+Proxy Authentication Required\b|proxy authentication required|username\/password authentication failed|socks5.*auth(?:entication)?\s+fail/i;

export function isHttpAuthFailureStatus(statusLine: string): boolean {
  return HTTP_407_STATUS_RE.test(statusLine.trim());
}

export function isSocks5AuthFailureError(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error ?? "");
  return SOCKS5_AUTH_ERROR_RE.test(message);
}

export function isMihomoAuthFailureLine(line: string): boolean {
  return MIHOMO_AUTH_FAILURE_RE.test(line);
}

export class ProxyAuthCircuitBreaker {
  private readonly failureThreshold: number;
  private readonly baseCooldownMs: number;
  private readonly maxCooldownMs: number;
  private readonly now: () => number;
  private readonly log: (msg: string) => void;

  private state: ProxyAuthBreakerState = "closed";
  private consecutiveFailures = 0;
  private currentCooldownMs: number;
  private openUntil = 0;
  private probeInFlight = false;
  private suppressed = 0;

  constructor(options: ProxyAuthBreakerOptions = {}) {
    this.failureThreshold = Math.max(1, Math.floor(options.failureThreshold ?? DEFAULT_AUTH_FAILURE_THRESHOLD));
    this.baseCooldownMs = Math.max(1, Math.floor(options.cooldownMs ?? DEFAULT_AUTH_COOLDOWN_MS));
    this.maxCooldownMs = Math.max(this.baseCooldownMs, Math.floor(options.maxCooldownMs ?? DEFAULT_AUTH_MAX_COOLDOWN_MS));
    this.currentCooldownMs = this.baseCooldownMs;
    this.now = options.now ?? (() => Date.now());
    this.log = options.log ?? (() => {});
  }

  isOpen(): boolean {
    return this.state === "open" && this.now() < this.openUntil;
  }

  snapshot(): ProxyAuthBreakerSnapshot {
    return {
      state: this.state,
      consecutiveFailures: this.consecutiveFailures,
      openUntil: this.openUntil,
      suppressed: this.suppressed,
      currentCooldownMs: this.currentCooldownMs,
    };
  }

  tryAcquire(): { allowed: boolean; probe: boolean } {
    if (this.state === "closed") {
      return { allowed: true, probe: false };
    }
    if (this.state === "open") {
      if (this.now() < this.openUntil) {
        this.suppressed += 1;
        return { allowed: false, probe: false };
      }
      this.state = "half_open";
      this.probeInFlight = true;
      return { allowed: true, probe: true };
    }
    // half_open: allow at most one concurrent probe to prevent burst stampedes.
    if (this.probeInFlight) {
      this.suppressed += 1;
      return { allowed: false, probe: false };
    }
    this.probeInFlight = true;
    return { allowed: true, probe: true };
  }

  /**
   * Record an upstream proxy authentication rejection.
   * Returns `true` iff this call transitioned the breaker into the `open` state.
   */
  recordAuthFailure(reason?: string): boolean {
    const prevState = this.state;
    this.consecutiveFailures += 1;
    this.probeInFlight = false;

    if (prevState === "open") {
      // Already open (concurrent in-flight request failed right after trip).
      if (this.now() < this.openUntil) return false;
    }

    if (prevState === "half_open" || this.consecutiveFailures >= this.failureThreshold) {
      this.currentCooldownMs = prevState === "half_open"
        ? Math.min(this.currentCooldownMs * 2, this.maxCooldownMs)
        : this.baseCooldownMs;
      this.state = "open";
      this.openUntil = this.now() + this.currentCooldownMs;
      const suppressedCount = this.suppressed;
      this.suppressed = 0;
      const suffix = [
        suppressedCount > 0 ? `suppressed=${suppressedCount}` : "",
        reason ? `reason=${reason}` : "",
      ].filter(Boolean).join(" ");
      this.log(
        `proxy_auth_breaker state=open failures=${this.consecutiveFailures} cooldownMs=${this.currentCooldownMs}` +
        (suffix ? ` ${suffix}` : ""),
      );
      return true;
    }
    return false;
  }

  recordSuccess(): void {
    const wasNonClosed = this.state !== "closed";
    this.probeInFlight = false;
    this.state = "closed";
    this.consecutiveFailures = 0;
    this.currentCooldownMs = this.baseCooldownMs;
    this.openUntil = 0;
    const suppressedCount = this.suppressed;
    this.suppressed = 0;
    if (wasNonClosed) {
      this.log(`proxy_auth_breaker state=closed${suppressedCount > 0 ? ` suppressed=${suppressedCount}` : ""}`);
    }
  }

  releaseProbeWithoutOutcome(): void {
    if (this.state === "half_open") {
      this.probeInFlight = false;
    }
  }
}
