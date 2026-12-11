import { test, expect } from "bun:test";
import { availableLanguages, detectLanguage, languageNativeName, translate } from "./i18n.tsx";
import enUS from "./locales/en-US.json";
import zhCN from "./locales/zh-CN.json";
import ruRU from "./locales/ru-RU.json";

const tables = {
  "en-US": enUS as Record<string, string>,
  "zh-CN": zhCN as Record<string, string>,
  "ru-RU": ruRU as Record<string, string>,
};

// Keys are the English source strings, so en-US only carries the keys whose
// value differs from the key. Every translated key must still exist in the UI
// source, or the translation is dead.
test("every zh-CN key is an English string used in the web source and ru-RU covers all Mihomo keys", async () => {
  const sources = await Promise.all(
    ["app.tsx", "proxies.tsx", "webdav-sync.tsx", "maitian-ops.tsx", "scripts.tsx", "trash.tsx", "proxy-offer.tsx", "store.tsx", "services.tsx", "agent.tsx", "support.tsx", "markdown.tsx", "desktop-update-result.ts"]
      .map((file) => Bun.file(new URL(`./${file}`, import.meta.url)).text()),
  );
  const source = sources.join("\n").replaceAll("\r\n", "\n");
  const stale = Object.keys(tables["zh-CN"]).filter((key) => !key.startsWith("language.") && !source.includes(key));
  expect(stale).toEqual([]);
  for (const requiredMihomoKey of [
    "Mihomo kernel",
    "Install Mihomo",
    "Manage Mihomo nodes & chains",
    "Supports HTTP, SOCKS5, and Mihomo protocols (VLESS, VMess, Trojan, SS, Hysteria 2, TUIC, WireGuard, AnyTLS) as well as chained proxies.",
    "Sync profiles, portable login sessions (cookies & localStorage), and your Mihomo proxy pool across devices with client-side AES-256-GCM encryption.",
    "Profiles support 3 modes: Direct (bypasses system proxy), Local Clash (uses the address below), and Proxy Node (independent Mihomo / chained node bypassing Clash TUN).",
    "Route single-hop HTTP/SOCKS5 proxy nodes via Mihomo (recommended for Clash TUN bypass)",
    "Clash / Mihomo TUN bypass rules",
    "Routes traffic through your local Clash / Mihomo proxy at {url}. Even if Clash TUN has DIRECT rules for Chrome, 127.0.0.1 still enters Clash.",
    "Independent proxy routed via Mihomo (bypasses Clash TUN when DIRECT rule is set).",
    "Delete subscription \"{name}\" ({count} nodes, {affected} affected profiles)?",
    "This will remove the saved proxy configuration from this profile. Continue?",
    "Verified",
    "Unverified",
    "External",
    "Installed",
    "Not installed",
    "Unsupported",
  ]) {
    expect(source).toContain(requiredMihomoKey);
    expect(tables["zh-CN"][requiredMihomoKey]).toBeTruthy();
    expect(tables["ru-RU"][requiredMihomoKey]).toBeTruthy();
  }
  const staleSingBox = Object.keys(tables["ru-RU"]).filter((key) => /sing-?box/i.test(key));
  expect(staleSingBox).toEqual([]);
});

test("t() returns the translation for the active language", () => {
  expect(translate(tables, "zh-CN", "Appearance")).toBe(tables["zh-CN"]!["Appearance"]!);
  expect(translate(tables, "en-US", "Appearance")).toBe("Appearance");
});

test("t() falls back to English for missing keys", () => {
  const partial = {
    "en-US": { hello: "Hello" },
    "xx-YY": {} as Record<string, string>,
  };
  // Missing in xx-YY → English catalog value.
  expect(translate(partial, "xx-YY", "hello")).toBe("Hello");
  // Missing everywhere → the key itself.
  expect(translate(partial, "xx-YY", "unknown.key")).toBe("unknown.key");
  // Unknown language → English catalog.
  expect(translate(partial, "zz-ZZ", "hello")).toBe("Hello");
});

test("t() interpolates {name} and {{name}} placeholders", () => {
  const partial = { "en-US": { greeting: "Hello {name}", formal: "Hi {{name}}" } };
  expect(translate(partial, "en-US", "greeting", { name: "Ada" })).toBe("Hello Ada");
  expect(translate(partial, "en-US", "formal", { name: "Ada" })).toBe("Hi Ada");
  expect(translate(partial, "en-US", "greeting")).toBe("Hello {name}");
});

test("availableLanguages lists bundled locales with native names", () => {
  expect(availableLanguages()).toContain("en-US");
  expect(availableLanguages()).toContain("zh-CN");
  expect(languageNativeName("en-US")).toBe("English");
  expect(languageNativeName("zh-CN")).toBe("简体中文");
  expect(languageNativeName("xx-YY")).toBe("xx-YY");
});

test("detectLanguage matches the system language exactly, then by primary tag", () => {
  const known = ["en-US", "zh-CN", "ru-RU"];
  expect(detectLanguage(["zh-CN", "en"], known)).toBe("zh-CN");
  expect(detectLanguage(["zh-Hans-CN", "en-GB"], known)).toBe("zh-CN");
  expect(detectLanguage(["ru"], known)).toBe("ru-RU");
  expect(detectLanguage(["en-GB", "zh"], known)).toBe("en-US");
  expect(detectLanguage(["fr-FR", "de"], known)).toBeNull();
  expect(detectLanguage([], known)).toBeNull();
});

// Source strings that predate this gate and are still English in zh-CN. The
// list may only shrink: a new t("…") call must ship a translation. (ru-RU is a
// partial translation across the whole dashboard, so only new keys are required
// there; the global backlog is tracked separately.)
const KNOWN_UNTRANSLATED_ZH = new Set([
  "AliasMode Chromium 155",
  "CPU",
  "CloakBrowser 146",
  "Effective access: {permission}",
  "Folder access includes all subfolders. The strongest grant applies.",
  "Folder path",
  "Inherited access follows the new parent folder.",
  "Inherited: {permission}",
  "Invite members in Settings → Team to share access.",
  "Manage access for {profile}",
  "Move {folder}",
  "Owners and admins have access to all folders and profiles.",
  "Parent folder",
  "Profile access shares only this profile and follows it when moved.",
  "Top level",
  "Version {version} is ready. Active browsers will be saved and closed.",
  "{downloaded} MB",
]);

test("every t() key used in the web source is translated (or in the frozen backlog)", async () => {
  const files = await Array.fromAsync(new Bun.Glob("*.{ts,tsx}").scan(new URL(".", import.meta.url).pathname));
  const sources = await Promise.all(files.map((file) => Bun.file(new URL(`./${file}`, import.meta.url)).text()));
  const keys = new Set<string>();
  for (const src of sources) {
    for (const match of src.matchAll(/(?<![\w.])t\(\s*"((?:[^"\\\n]|\\.)*)"/g)) keys.add(match[1]!);
  }
  expect(keys.size).toBeGreaterThan(500);
  expect([...keys].filter((key) => !(key in tables["zh-CN"]) && !KNOWN_UNTRANSLATED_ZH.has(key))).toEqual([]);
  // The backlog cannot rot: nothing in it may already be translated.
  expect([...KNOWN_UNTRANSLATED_ZH].filter((key) => key in tables["zh-CN"])).toEqual([]);
  // Keys added with the uncertain launch state must exist in every locale.
  for (const key of [
    "Reclaim",
    "unknown",
    "A launch record exists but AliasMode cannot prove this browser is alive. Close it to reclaim the profile.",
  ]) {
    expect(tables["zh-CN"][key]).toBeTruthy();
    expect(tables["ru-RU"][key]).toBeTruthy();
  }
});
