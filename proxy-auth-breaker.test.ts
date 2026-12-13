import { expect, test } from "bun:test";
import {
  DEFAULT_AUTH_COOLDOWN_MS,
  DEFAULT_AUTH_FAILURE_THRESHOLD,
  DEFAULT_AUTH_MAX_COOLDOWN_MS,
  PROXY_AUTH_CIRCUIT_OPEN_RESPONSE,
  PROXY_AUTH_FAILED_RESPONSE,
  ProxyAuthCircuitBreaker,
  isHttpAuthFailureStatus,
  isMihomoAuthFailureLine,
  isSocks5AuthFailureError,
} from "./proxy-auth-breaker.ts";

test("ProxyAuthCircuitBreaker opens after threshold, suppresses during cooldown, and recovers on half-open success", () => {
  let now = 1_000;
  const logs: string[] = [];
  const breaker = new ProxyAuthCircuitBreaker({
    failureThreshold: 3,
    cooldownMs: 10_000,
    maxCooldownMs: 40_000,
    now: () => now,
    log: (m) => logs.push(m),
  });

  expect(DEFAULT_AUTH_FAILURE_THRESHOLD).toBe(3);
  expect(DEFAULT_AUTH_COOLDOWN_MS).toBe(30_000);
  expect(DEFAULT_AUTH_MAX_COOLDOWN_MS).toBe(120_000);

  // First two failures stay closed.
  expect(breaker.tryAcquire()).toEqual({ allowed: true, probe: false });
  expect(breaker.recordAuthFailure("http_407")).toBe(false);
  expect(breaker.isOpen()).toBe(false);

  expect(breaker.tryAcquire()).toEqual({ allowed: true, probe: false });
  expect(breaker.recordAuthFailure("http_407")).toBe(false);
  expect(breaker.isOpen()).toBe(false);

  // Third failure trips the breaker open.
  expect(breaker.tryAcquire()).toEqual({ allowed: true, probe: false });
  expect(breaker.recordAuthFailure("http_407")).toBe(true);
  expect(breaker.isOpen()).toBe(true);
  expect(logs).toEqual(["proxy_auth_breaker state=open failures=3 cooldownMs=10000 reason=http_407"]);

  // Concurrent in-flight failure right after tripping does not duplicate the open log.
  expect(breaker.recordAuthFailure("http_407")).toBe(false);
  expect(logs).toHaveLength(1);

  // While open, requests are suppressed without dialing upstream.
  now += 5_000;
  expect(breaker.tryAcquire()).toEqual({ allowed: false, probe: false });
  expect(breaker.tryAcquire()).toEqual({ allowed: false, probe: false });
  expect(breaker.snapshot().suppressed).toBe(2);

  // After cooldown, exactly one half-open probe is permitted; concurrent callers are still suppressed.
  now += 5_000;
  expect(breaker.tryAcquire()).toEqual({ allowed: true, probe: true });
  expect(breaker.tryAcquire()).toEqual({ allowed: false, probe: false });

  // Half-open probe failure doubles the cooldown and logs suppressed count.
  expect(breaker.recordAuthFailure("http_407")).toBe(true);
  expect(breaker.snapshot().currentCooldownMs).toBe(20_000);
  expect(logs.at(-1)).toBe("proxy_auth_breaker state=open failures=5 cooldownMs=20000 suppressed=3 reason=http_407");

  // Non-auth outcome releases half-open slot without re-opening.
  now += 20_000;
  expect(breaker.tryAcquire()).toEqual({ allowed: true, probe: true });
  breaker.releaseProbeWithoutOutcome();
  expect(breaker.tryAcquire()).toEqual({ allowed: true, probe: true });

  // Successful half-open probe resets breaker to closed and restores base cooldown.
  breaker.recordSuccess();
  expect(breaker.isOpen()).toBe(false);
  expect(breaker.snapshot()).toMatchObject({
    state: "closed",
    consecutiveFailures: 0,
    currentCooldownMs: 10_000,
    suppressed: 0,
  });
  expect(logs.at(-1)).toBe("proxy_auth_breaker state=closed");
});

test("ProxyAuthCircuitBreaker backoff caps at maxCooldownMs", () => {
  let now = 0;
  const breaker = new ProxyAuthCircuitBreaker({
    failureThreshold: 1,
    cooldownMs: 10_000,
    maxCooldownMs: 25_000,
    now: () => now,
  });
  breaker.recordAuthFailure();
  expect(breaker.snapshot().currentCooldownMs).toBe(10_000);
  now += 10_000;
  expect(breaker.tryAcquire()).toEqual({ allowed: true, probe: true });
  breaker.recordAuthFailure();
  expect(breaker.snapshot().currentCooldownMs).toBe(20_000);
  now += 20_000;
  expect(breaker.tryAcquire()).toEqual({ allowed: true, probe: true });
  breaker.recordAuthFailure();
  expect(breaker.snapshot().currentCooldownMs).toBe(25_000);
});

test("auth failure classifiers match HTTP 407, SOCKS5 auth, and Mihomo warnings accurately", () => {
  expect(isHttpAuthFailureStatus("HTTP/1.1 407 Proxy Authentication Required")).toBe(true);
  expect(isHttpAuthFailureStatus("HTTP/1.0 407")).toBe(true);
  expect(isHttpAuthFailureStatus("HTTP/1.1 200 Connection established")).toBe(false);
  expect(isHttpAuthFailureStatus("HTTP/1.1 502 Bad Gateway")).toBe(false);
  expect(isHttpAuthFailureStatus("HTTP/1.1 4070 Custom")).toBe(false);

  expect(isSocks5AuthFailureError(new Error("SOCKS5 proxy authentication failed"))).toBe(true);
  expect(isSocks5AuthFailureError(new Error("SOCKS5 proxy rejected all authentication methods"))).toBe(true);
  expect(isSocks5AuthFailureError(new Error("SOCKS5 proxy refused required username/password authentication (selected 0)"))).toBe(true);
  expect(isSocks5AuthFailureError(new Error("SOCKS5 CONNECT failed with status 4"))).toBe(false);

  expect(isMihomoAuthFailureLine('level=warning msg="[TCP] dial proxy (match Match/) 127.0.0.1:62109 --> example.com:443 error: HTTP need auth"')).toBe(true);
  expect(isMihomoAuthFailureLine("dial error: 407 Proxy Authentication Required")).toBe(true);
  expect(isMihomoAuthFailureLine("socks5 username/password authentication failed")).toBe(true);
  expect(isMihomoAuthFailureLine('level=warning msg="[TCP] dial proxy error: connection refused"')).toBe(false);
});

test("HTTP 502 breaker responses declare exact Content-Length matching body byte length", () => {
  for (const response of [PROXY_AUTH_CIRCUIT_OPEN_RESPONSE, PROXY_AUTH_FAILED_RESPONSE]) {
    const sep = response.indexOf("\r\n\r\n");
    expect(sep).toBeGreaterThan(0);
    const headers = response.slice(0, sep);
    const body = response.slice(sep + 4);
    const match = headers.match(/^Content-Length:\s*(\d+)$/mi);
    expect(match).not.toBeNull();
    expect(Number(match![1])).toBe(Buffer.byteLength(body, "utf8"));
  }
  expect(PROXY_AUTH_CIRCUIT_OPEN_RESPONSE).toContain("Content-Length: 51\r\n");
  expect(PROXY_AUTH_FAILED_RESPONSE).toContain("Content-Length: 36\r\n");
});
