/**
 * Diagnostics: launch imported profiles and collect hard evidence that the
 * CloakBrowser setup is sound, so the report can be eyeballed (or forwarded)
 * to confirm everything before any real campaign traffic.
 *
 * Per profile it gathers, over CDP:
 *   - egress IP + geo (is the proxy actually in use? not bypassed?)
 *   - user agent + UA Client Hints (and whether they agree)
 *   - canvas / WebGL / audio fingerprints (unique per profile? stable on relaunch?)
 *   - WebRTC candidate IPs (real-IP leak?)
 *   - timezone / locale / screen
 *   - x.com login state (did the injected cookies land?)
 *
 * The collection shell (CDP + network) is deliberately thin and untested here;
 * the verdict logic lives in `analyze()`, which is pure and unit-tested. The
 * report intentionally omits cookie values and passwords — but it DOES contain
 * proxy hosts and egress IPs, so treat it as sensitive.
 */

import type { Profile } from "./types.ts";
import { fetchDirectEgress, parseEgressResponse, resolveEgressEndpoints, type EgressInfo } from "./egress.ts";
import { runPlaywrightWorker } from "./playwright-runtime.ts";

// Preserve diagnose.ts's existing public type surface while sharing the parser.
export type { EgressInfo } from "./egress.ts";

export interface FingerprintSample {
  userAgent?: string;
  uaDataPlatform?: string;
  uaDataBrands?: string[];
  uaDataPlatformVersion?: string;
  uaFullVersionList?: string[];
  uaFullVersion?: string;
  platform?: string;
  language?: string;
  languages?: string[];
  timezone?: string;
  hardwareConcurrency?: number;
  deviceMemory?: number;
  screen?: { width: number; height: number; availWidth: number; availHeight: number; availLeft?: number; availTop?: number; colorDepth: number; dpr: number };
  webglVendor?: string;
  webglRenderer?: string;
  canvasHash?: string;
  audioHash?: string;
  errors?: Record<string, string>;
}

export interface LoginInfo {
  loggedIn: boolean;
  loggedOut: boolean;
  url?: string;
  title?: string;
}

export interface ProfileReport {
  profileId: string;
  ok: boolean;
  error?: string;
  proxyConfigured: { host: string; port: string } | null;
  /** The profile's stored screen, compared against what the browser reports. */
  screenConfigured: { width: number; height: number } | null;
  egress: EgressInfo | null;
  fingerprint: FingerprintSample | null;
  /** Second sample after a relaunch, when --relaunch is used. */
  fingerprintRelaunch?: FingerprintSample | null;
  webrtcIps?: string[];
  login: LoginInfo | null;
}

export interface DiagnoseReport {
  generatedAt: number;
  baselineRealIp?: string;
  profiles: ProfileReport[];
  analysis: Analysis;
}

export interface Analysis {
  total: number;
  okCount: number;
  proxy: { ok: string[]; bypassed: string[]; matchesConfiguredHost: string[]; noEgress: string[]; inconclusive: string[] };
  webrtcLeaks: string[];
  fingerprintCollisions: { canvas: Collision[]; audio: Collision[]; webgl: Collision[] };
  uaInconsistencies: { profileId: string; reason: string }[];
  unstableFingerprints: string[];
  login: { loggedIn: string[]; loggedOut: string[]; unknown: string[] };
  screenMismatches: { profileId: string; configured: string; seen: string }[];
  verdicts: string[];
}

export interface Collision {
  value: string;
  profiles: string[];
}

// ---------------------------------------------------------------------------
// Pure analysis — the tested core.
// ---------------------------------------------------------------------------

function dupes(pairs: { profileId: string; value?: string }[]): Collision[] {
  const byValue = new Map<string, string[]>();
  for (const { profileId, value } of pairs) {
    if (!value) continue;
    const list = byValue.get(value) ?? [];
    list.push(profileId);
    byValue.set(value, list);
  }
  return [...byValue.entries()].filter(([, ps]) => ps.length > 1).map(([value, profiles]) => ({ value, profiles }));
}

/** Infer the expected platform token CloakBrowser's UA-CH should report. */
function expectedPlatform(ua: string | undefined): string | null {
  const s = (ua ?? "").toLowerCase();
  if (s.includes("mac os") || s.includes("macintosh")) return "macOS";
  if (s.includes("linux") && !s.includes("android")) return "Linux";
  if (s.includes("windows")) return "Windows";
  return null;
}

export function analyze(profiles: ProfileReport[], baselineRealIp?: string): Analysis {
  const a: Analysis = {
    total: profiles.length,
    okCount: profiles.filter((p) => p.ok).length,
    proxy: { ok: [], bypassed: [], matchesConfiguredHost: [], noEgress: [], inconclusive: [] },
    webrtcLeaks: [],
    fingerprintCollisions: { canvas: [], audio: [], webgl: [] },
    uaInconsistencies: [],
    unstableFingerprints: [],
    login: { loggedIn: [], loggedOut: [], unknown: [] },
    screenMismatches: [],
    verdicts: [],
  };

  for (const p of profiles) {
    // Proxy: the critical check is bypass (browser egress == this machine's IP).
    const egressIp = p.egress?.ip;
    if (!egressIp) {
      a.proxy.noEgress.push(p.profileId);
    } else if (!baselineRealIp) {
      // Without the real-IP baseline we cannot prove the proxy isn't bypassed —
      // report as inconclusive rather than falsely green-lighting it.
      a.proxy.inconclusive.push(p.profileId);
    } else if (egressIp === baselineRealIp) {
      a.proxy.bypassed.push(p.profileId);
    } else {
      a.proxy.ok.push(p.profileId);
      if (p.proxyConfigured && egressIp === p.proxyConfigured.host) a.proxy.matchesConfiguredHost.push(p.profileId);
    }

    // WebRTC: any candidate equal to the real IP is a leak.
    if (baselineRealIp && p.webrtcIps?.includes(baselineRealIp)) a.webrtcLeaks.push(p.profileId);

    // UA vs UA-CH consistency.
    const fp = p.fingerprint;
    if (fp?.userAgent && fp.uaDataPlatform) {
      const want = expectedPlatform(fp.userAgent);
      if (want && fp.uaDataPlatform !== want) {
        a.uaInconsistencies.push({ profileId: p.profileId, reason: `UA implies ${want} but UA-CH platform is ${fp.uaDataPlatform}` });
      }
    }

    // Screen: the browser-reported resolution must match the spoofed value.
    const screen = p.fingerprint?.screen;
    if (screen && p.screenConfigured) {
      if (screen.width !== p.screenConfigured.width || screen.height !== p.screenConfigured.height) {
        a.screenMismatches.push({
          profileId: p.profileId,
          configured: `${p.screenConfigured.width}x${p.screenConfigured.height}`,
          seen: `${screen.width}x${screen.height}`,
        });
      }
    }

    // Login tally.
    if (p.login?.loggedIn) a.login.loggedIn.push(p.profileId);
    else if (p.login?.loggedOut) a.login.loggedOut.push(p.profileId);
    else a.login.unknown.push(p.profileId);

    // Fingerprint stability across relaunch (same profile must look identical).
    if (p.fingerprintRelaunch && fp) {
      if (fp.canvasHash && p.fingerprintRelaunch.canvasHash && fp.canvasHash !== p.fingerprintRelaunch.canvasHash) {
        a.unstableFingerprints.push(p.profileId);
      }
    }
  }

  // Cross-profile uniqueness (noise-based surfaces should differ per seed).
  a.fingerprintCollisions.canvas = dupes(profiles.map((p) => ({ profileId: p.profileId, value: p.fingerprint?.canvasHash })));
  a.fingerprintCollisions.audio = dupes(profiles.map((p) => ({ profileId: p.profileId, value: p.fingerprint?.audioHash })));
  a.fingerprintCollisions.webgl = dupes(
    profiles.map((p) => ({ profileId: p.profileId, value: p.fingerprint?.webglRenderer })),
  );

  // Verdicts: plain-language pass/fail lines for the summary.
  const v = a.verdicts;
  v.push(`${a.okCount}/${a.total} profiles launched and probed cleanly`);
  if (a.proxy.bypassed.length) v.push(`❌ PROXY BYPASSED on ${a.proxy.bypassed.length} profile(s): ${a.proxy.bypassed.join(", ")} — egress equals this machine's IP`);
  else if (a.proxy.inconclusive.length) v.push(`⚠️  proxy bypass could NOT be checked for ${a.proxy.inconclusive.length} profile(s) — this machine's real-IP baseline was unavailable; rerun with the baseline before trusting the proxy`);
  else if (a.proxy.noEgress.length) v.push(`⚠️  no egress IP captured for ${a.proxy.noEgress.length} profile(s) — cannot confirm proxy`);
  else v.push(`✅ proxy in use on all ${a.proxy.ok.length} profile(s) (no bypass to host IP)`);
  if (a.webrtcLeaks.length) v.push(`❌ WebRTC leaks real IP on: ${a.webrtcLeaks.join(", ")}`);
  else v.push(`✅ no WebRTC real-IP leak detected`);
  if (a.fingerprintCollisions.canvas.length) v.push(`❌ canvas fingerprint COLLISION across profiles: ${a.fingerprintCollisions.canvas.map((c) => c.profiles.join("+")).join("; ")}`);
  else v.push(`✅ canvas fingerprints unique across profiles`);
  if (a.unstableFingerprints.length) v.push(`❌ fingerprint changed across relaunch on: ${a.unstableFingerprints.join(", ")}`);
  if (a.uaInconsistencies.length) v.push(`⚠️  UA/UA-CH mismatch on ${a.uaInconsistencies.length} profile(s)`);
  const screensCompared = profiles.filter((p) => p.fingerprint?.screen && p.screenConfigured).length;
  if (a.screenMismatches.length) v.push(`⚠️  screen resolution mismatch on ${a.screenMismatches.length} profile(s): ${a.screenMismatches.map((s) => `${s.profileId} ${s.seen}≠${s.configured}`).join(", ")}`);
  else if (screensCompared) v.push(`✅ screen resolution matches the spoofed value on all ${screensCompared} profile(s)`);
  v.push(`login: ${a.login.loggedIn.length} signed in, ${a.login.loggedOut.length} signed out, ${a.login.unknown.length} unknown`);

  return a;
}

// ---------------------------------------------------------------------------
// In-browser probes (serialized to the page; must be self-contained).
// ---------------------------------------------------------------------------

export async function fingerprintProbe(): Promise<FingerprintSample> {
  const out: FingerprintSample = { errors: {} };
  const err = (k: string, e: unknown) => {
    out.errors![k] = e instanceof Error ? e.message : String(e);
  };
  try {
    out.userAgent = navigator.userAgent;
    out.platform = (navigator as any).platform;
    out.language = navigator.language;
    out.languages = navigator.languages as string[];
    out.hardwareConcurrency = navigator.hardwareConcurrency;
    out.deviceMemory = (navigator as any).deviceMemory;
    out.timezone = Intl.DateTimeFormat().resolvedOptions().timeZone;
    out.screen = {
      width: screen.width,
      height: screen.height,
      availWidth: screen.availWidth,
      availHeight: screen.availHeight,
      availLeft: (screen as any).availLeft,
      availTop: (screen as any).availTop,
      colorDepth: screen.colorDepth,
      dpr: devicePixelRatio,
    };
  } catch (e) {
    err("nav", e);
  }
  try {
    const uaData = (navigator as any).userAgentData;
    if (uaData) {
      const hi = await uaData.getHighEntropyValues(["platform", "platformVersion", "uaFullVersion", "fullVersionList"]);
      out.uaDataPlatform = hi.platform;
      out.uaDataPlatformVersion = hi.platformVersion;
      out.uaFullVersion = hi.uaFullVersion;
      out.uaFullVersionList = hi.fullVersionList?.map((b: any) => `${b.brand} ${b.version}`);
      out.uaDataBrands = (uaData.brands ?? []).map((b: any) => `${b.brand} ${b.version}`);
    }
  } catch (e) {
    err("uaData", e);
  }
  try {
    const c = document.createElement("canvas");
    const gl = (c.getContext("webgl") || c.getContext("experimental-webgl")) as WebGLRenderingContext | null;
    if (gl) {
      const dbg = gl.getExtension("WEBGL_debug_renderer_info");
      if (dbg) {
        out.webglVendor = String(gl.getParameter((dbg as any).UNMASKED_VENDOR_WEBGL));
        out.webglRenderer = String(gl.getParameter((dbg as any).UNMASKED_RENDERER_WEBGL));
      }
    }
  } catch (e) {
    err("webgl", e);
  }
  // SHA-256 must work in every page this probe runs in. Web Crypto only exists in
  // a secure context, so a plain http page makes `crypto.subtle` undefined and
  // took canvas AND audio down together with a bare "TypeError". Fall back to a
  // self-contained implementation; this function is serialized with toString(),
  // so it cannot call a helper from this module.
  const sha256Hex = (data: Uint8Array): string => {
    const K = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    const H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));
    const len = data.length;
    const bits = len * 8;
    const padded = new Uint8Array(((len + 9 + 63) >> 6) << 6);
    padded.set(data);
    padded[len] = 0x80;
    const view = new DataView(padded.buffer);
    view.setUint32(padded.length - 8, Math.floor(bits / 0x100000000), false);
    view.setUint32(padded.length - 4, bits >>> 0, false);
    const w = new Uint32Array(64);
    for (let off = 0; off < padded.length; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15]!, 7) ^ rotr(w[i - 15]!, 18) ^ (w[i - 15]! >>> 3);
        const s1 = rotr(w[i - 2]!, 17) ^ rotr(w[i - 2]!, 19) ^ (w[i - 2]! >>> 10);
        w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
      }
      let a = H[0]!, b = H[1]!, c = H[2]!, d = H[3]!, e = H[4]!, f = H[5]!, g = H[6]!, h = H[7]!;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[i]! + w[i]!) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0]! + a) >>> 0; H[1] = (H[1]! + b) >>> 0;
      H[2] = (H[2]! + c) >>> 0; H[3] = (H[3]! + d) >>> 0;
      H[4] = (H[4]! + e) >>> 0; H[5] = (H[5]! + f) >>> 0;
      H[6] = (H[6]! + g) >>> 0; H[7] = (H[7]! + h) >>> 0;
    }
    return H.map((x) => x.toString(16).padStart(8, "0")).join("");
  };
  const sha = async (s: string) => {
    const bytes = new TextEncoder().encode(s);
    const subtle = (globalThis as any).crypto?.subtle;
    if (subtle?.digest) {
      try {
        const buf = await subtle.digest("SHA-256", bytes);
        return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
      } catch {
        // Insecure context or a blocked digest; the fallback must still deliver.
      }
    }
    return sha256Hex(bytes);
  };
  try {
    const c = document.createElement("canvas");
    c.width = 240;
    c.height = 60;
    const ctx = c.getContext("2d")!;
    ctx.textBaseline = "top";
    ctx.font = "14px Arial";
    ctx.fillStyle = "#f60";
    ctx.fillRect(10, 10, 100, 30);
    ctx.fillStyle = "#069";
    ctx.fillText("Cloak fingerprint \u{1F3A8}", 2, 15);
    out.canvasHash = await sha(c.toDataURL());
  } catch (e) {
    err("canvas", e);
  }
  try {
    const Ctx = (window as any).OfflineAudioContext || (window as any).webkitOfflineAudioContext;
    const ac = new Ctx(1, 5000, 44100);
    const osc = ac.createOscillator();
    osc.type = "triangle";
    osc.frequency.value = 10000;
    const comp = ac.createDynamicsCompressor();
    osc.connect(comp);
    comp.connect(ac.destination);
    osc.start(0);
    const buf: AudioBuffer = await ac.startRendering();
    // Firefox runs this probe in a privileged compartment: reading a typed array
    // straight out of the buffer is refused ("TypedArray data over Xrays…"), so
    // copy through the API meant for crossing that boundary. Canvas already
    // worked; without this, audio alone stayed unavailable.
    const data = new Float32Array(1000);
    if (typeof buf.copyFromChannel === "function") buf.copyFromChannel(data, 0);
    else data.set(buf.getChannelData(0).subarray(0, 1000));
    let sum = 0;
    for (const x of data) sum += Math.abs(x);
    out.audioHash = await sha(String(sum));
  } catch (e) {
    err("audio", e);
  }
  return out;
}

function loginProbe(): LoginInfo {
  const url = location.href;
  const loggedIn = !!document.querySelector(
    '[data-testid="SideNav_NewTweet_Button"], [data-testid="AppTabBar_Home_Link"], [aria-label="Home timeline"]',
  );
  const loggedOut =
    !!document.querySelector('input[name="text"], a[href="/login"], [data-testid="loginButton"]') ||
    /\/login|\/i\/flow\/login|logout/.test(url);
  return { url, loggedIn, loggedOut, title: document.title };
}

async function webrtcProbe(): Promise<string[]> {
  return new Promise<string[]>((resolve) => {
    const ips = new Set<string>();
    try {
      const pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.l.google.com:19302" }] });
      pc.createDataChannel("x");
      pc.onicecandidate = (e) => {
        if (!e.candidate) {
          resolve([...ips]);
          return;
        }
        const cand = e.candidate;
        // Modern browsers expose the parsed address; prefer it.
        const addr = ((cand as any).address || "").trim();
        if (addr && !addr.endsWith(".local")) {
          ips.add(addr);
          return;
        }
        // Skip mDNS-anonymized candidates (<uuid>.local) — they carry no real IP
        // and their hex would otherwise be misparsed as an address.
        const s = cand.candidate;
        if (/\.local\b/i.test(s)) return;
        const m = s.match(/(\d{1,3}(?:\.\d{1,3}){3})|([0-9a-f]{1,4}(?::[0-9a-f]{1,4}){2,7})/i);
        if (m) ips.add(m[0]);
      };
      pc.createOffer().then((o) => pc.setLocalDescription(o));
      setTimeout(() => resolve([...ips]), 3000);
    } catch {
      resolve([]);
    }
  });
}

// ---------------------------------------------------------------------------
// CDP collection shell (untested; mirrors launcher's default-impl pattern).
// ---------------------------------------------------------------------------

/** Egress via the diagnostic page itself (interactive tooling only; the launch path never does this). */
async function diagnosePageEgress(page: any, timeoutMs: number): Promise<EgressInfo | null> {
  for (const endpoint of resolveEgressEndpoints()) {
    try {
      const response = await page.goto(endpoint, { waitUntil: "domcontentloaded", timeout: timeoutMs });
      if (!response?.ok()) continue;
      const info = parseEgressResponse(await page.locator("body").innerText({ timeout: Math.min(timeoutMs, 5_000) }));
      if (info) return info;
    } catch {
      // next endpoint
    }
  }
  return null;
}

export interface DiagnoseProfileOptions {
  timeoutMs?: number;
  collectLogin?: boolean;
}

/** Connect over CDP and collect one profile's full sample. */
export async function diagnoseOverCDP(
  ws: string,
  profile: Profile,
  opts: DiagnoseProfileOptions = {},
): Promise<Pick<ProfileReport, "fingerprint" | "egress" | "webrtcIps" | "login">> {
  const timeoutMs = opts.timeoutMs ?? 30_000;
  const result = await runPlaywrightWorker<{
    fingerprint: FingerprintSample;
    webrtcIps: string[];
    egress: string | null;
    login: LoginInfo | null;
  }>("diagnostics", {
    endpoint: ws,
    timeoutMs,
    collectLogin: opts.collectLogin !== false,
    fingerprintScript: `(${fingerprintProbe.toString()})()`,
    webrtcScript: `(${webrtcProbe.toString()})()`,
    loginScript: `(${loginProbe.toString()})()`,
    egressUrls: resolveEgressEndpoints(),
    connectTimeoutMs: timeoutMs,
  }, { timeoutMs: timeoutMs * 3 + 20_000 });
  return {
    fingerprint: result.fingerprint,
    egress: result.egress ? parseEgressResponse(result.egress) : null,
    webrtcIps: result.webrtcIps,
    login: result.login,
  };
}

// ---------------------------------------------------------------------------
// Orchestration over the manager's AdsPower-shaped HTTP API.
// ---------------------------------------------------------------------------

export interface RunDiagnosticsOptions {
  baseUrl: string;
  profiles: Profile[];
  relaunch?: boolean;
  collectLogin?: boolean;
  log?: (msg: string) => void;
  /** Called with the running report after each profile, for incremental persistence. */
  onProgress?: (report: DiagnoseReport) => void;
  /** Hard cap per profile so a hung CDP connection can't stall the whole run. */
  perProfileTimeoutMs?: number;
}

/** Reject if `p` doesn't settle within `ms`. */
function withTimeout<T>(p: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
    p.then((v) => { clearTimeout(t); resolve(v); }, (e) => { clearTimeout(t); reject(e); });
  });
}

async function apiStart(baseUrl: string, id: string): Promise<{ ws: string; port: number } | null> {
  const r = await (await fetch(`${baseUrl}/api/v1/browser/start?user_id=${encodeURIComponent(id)}`)).json();
  if (r.code !== 0) return null;
  return { ws: r.data.ws.puppeteer, port: Number(r.data.debug_port) };
}
async function apiStop(baseUrl: string, id: string): Promise<void> {
  await fetch(`${baseUrl}/api/v1/browser/stop?user_id=${encodeURIComponent(id)}`).catch(() => {});
}

/** This machine's own outbound IP (no proxy) — the bypass baseline. */
async function baselineRealIp(): Promise<string | undefined> {
  return (await fetchDirectEgress())?.ip;
}

/** Drive every profile through the manager, collect samples, and analyze. */
export async function runDiagnostics(opts: RunDiagnosticsOptions): Promise<DiagnoseReport> {
  const log = opts.log ?? ((m) => console.log(`[diagnose] ${m}`));
  const realIp = await baselineRealIp();
  log(`this machine's real IP (proxy-bypass baseline): ${realIp ?? "unknown"}`);

  const timeout = opts.perProfileTimeoutMs ?? 90_000;
  const reports: ProfileReport[] = [];
  const snapshot = (): DiagnoseReport => ({ generatedAt: Date.now(), baselineRealIp: realIp, profiles: reports, analysis: analyze(reports, realIp) });

  for (const profile of opts.profiles) {
    const proxyConfigured = profile.proxy ? { host: profile.proxy.host, port: profile.proxy.port } : null;
    const screenConfigured = { width: profile.screenWidth, height: profile.screenHeight };
    try {
      const first = await apiStart(opts.baseUrl, profile.id);
      if (!first) {
        reports.push({ profileId: profile.id, ok: false, error: "browser/start failed", proxyConfigured, screenConfigured, egress: null, fingerprint: null, login: null });
        continue;
      }
      const sample = await withTimeout(
        diagnoseOverCDP(first.ws, profile, { collectLogin: opts.collectLogin }),
        timeout,
        `diagnose ${profile.id}`,
      );

      let fingerprintRelaunch: FingerprintSample | null | undefined;
      if (opts.relaunch) {
        await apiStop(opts.baseUrl, profile.id);
        const second = await apiStart(opts.baseUrl, profile.id);
        if (second) {
          const s2 = await withTimeout(diagnoseOverCDP(second.ws, profile, { collectLogin: false }), timeout, `relaunch ${profile.id}`);
          fingerprintRelaunch = s2.fingerprint;
        }
      }

      const report: ProfileReport = { profileId: profile.id, ok: true, proxyConfigured, screenConfigured, ...sample, fingerprintRelaunch };
      reports.push(report);
      const eg = report.egress?.ip ?? "?";
      const proxyTag = !realIp ? "baseline?" : eg === realIp ? "❌BYPASS" : "ok";
      const li = report.login?.loggedIn ? "logged-in" : report.login?.loggedOut ? "logged-out" : "login?";
      log(`${profile.id}: egress=${eg} ${proxyTag} canvas=${report.fingerprint?.canvasHash?.slice(0, 8) ?? "?"} ${li}`);
    } catch (e) {
      reports.push({ profileId: profile.id, ok: false, error: e instanceof Error ? e.message : String(e), proxyConfigured, screenConfigured, egress: null, fingerprint: null, login: null });
      log(`${profile.id}: FAILED ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      await apiStop(opts.baseUrl, profile.id);
      opts.onProgress?.(snapshot());
    }
  }

  return snapshot();
}
