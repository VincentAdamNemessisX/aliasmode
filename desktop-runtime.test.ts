import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  DESKTOP_PROTOCOL,
  DESKTOP_SHUTDOWN_TIMEOUT_MS,
  DESKTOP_STOP_TIMEOUT_MS,
  ManagedDesktopRuntime,
  agentControlNonce,
  desktopHealthMetadata,
  desktopReadyRecord,
  isDesktopShutdownCommand,
} from "./desktop-runtime.ts";

const NONCE = "ab".repeat(32);

function admission(inFlight = 0, queued = 0): any {
  return { stats: () => ({ inFlight, queued }) };
}

test("desktop health metadata requires a nonce, version, and root", () => {
  expect(desktopHealthMetadata({}, undefined)).toBeNull();
  expect(desktopHealthMetadata({
    ALIASMODE_DESKTOP_NONCE: NONCE,
    ALIASMODE_DESKTOP_VERSION: "0.1.0-beta.1",
  }, "C:\\Users\\me\\AppData\\Roaming\\com.aliasmode.desktop")).toEqual({
    instance: NONCE,
    version: "0.1.0-beta.1",
    root: "C:\\Users\\me\\AppData\\Roaming\\com.aliasmode.desktop",
  });
  expect(() => desktopHealthMetadata({
    ALIASMODE_DESKTOP_NONCE: "not-a-nonce",
    ALIASMODE_DESKTOP_VERSION: "0.1.0-beta.1",
  }, "root")).toThrow("64 lowercase hexadecimal");
});

test("agent control uses a separate validated desktop nonce", () => {
  expect(agentControlNonce({})).toBeNull();
  expect(agentControlNonce({ ALIASMODE_AGENT_NONCE: NONCE })).toBe(NONCE);
  expect(() => agentControlNonce({ ALIASMODE_AGENT_NONCE: "invalid" }))
    .toThrow("ALIASMODE_AGENT_NONCE");
});

test("desktop readiness is emitted only for a valid owned port and pid", () => {
  expect(desktopReadyRecord(NONCE, 49_152, 42)).toEqual({
    protocol: DESKTOP_PROTOCOL,
    event: "ready",
    nonce: NONCE,
    pid: 42,
    port: 49_152,
  });
  expect(() => desktopReadyRecord(NONCE, 0, 42)).toThrow("port is invalid");
  expect(() => desktopReadyRecord(NONCE, 49_152, 0)).toThrow("pid is invalid");
});

test("desktop control accepts only the fixed nonce-bound shutdown command", () => {
  const valid = JSON.stringify({ protocol: DESKTOP_PROTOCOL, command: "shutdown", nonce: NONCE });
  expect(isDesktopShutdownCommand(valid, NONCE)).toBe(true);
  expect(isDesktopShutdownCommand(JSON.stringify({ protocol: DESKTOP_PROTOCOL, command: "shutdown", nonce: "cd".repeat(32) }), NONCE)).toBe(false);
  expect(isDesktopShutdownCommand(JSON.stringify({ protocol: DESKTOP_PROTOCOL, command: "run", nonce: NONCE }), NONCE)).toBe(false);
  expect(isDesktopShutdownCommand("not json", NONCE)).toBe(false);
});

test("desktop control gracefully shuts down when the parent stdin pipe closes", () => {
  const source = readFileSync(join(import.meta.dir, "cli.ts"), "utf8");
  expect(source).toContain('process.stdin.once("end", shutdown);');
  expect(source).toContain('process.stdin.once("close", shutdown);');
});

test("desktop shutdown coalesces and closes both listeners before authoritative local launches", async () => {
  const events: string[] = [];
  const runtime = new ManagedDesktopRuntime({
    server: { stop: async () => { events.push("dashboard"); } },
    automationServer: { stop: async () => { events.push("automation"); } },
    admission: admission(),
    store: {
      listLaunches: () => [{ profileId: "one" }, { profileId: "two" }],
      close: () => { events.push("store"); },
    },
    launcher: { stop: async (id) => { events.push(`stop:${id}`); return true; } },
    stopInbox: () => { events.push("inbox"); },
  });

  const first = runtime.shutdown();
  const second = runtime.shutdown();
  expect(first).toBe(second);
  await first;
  expect(events.slice(0, 2).sort()).toEqual(["automation", "dashboard"]);
  expect(events.slice(2)).toEqual(["inbox", "stop:one", "stop:two", "store"]);
});

test("desktop shutdown stops script workers before browser capture and store close", async () => {
  const events: string[] = [];
  const runtime = new ManagedDesktopRuntime({
    server: { stop: async () => { events.push("server"); }, stopScripts: async () => { events.push("scripts"); } },
    admission: admission(),
    store: { listLaunches: () => [{ profileId: "one" }], close: () => { events.push("store"); } },
    launcher: { stop: async () => { events.push("browser"); return true; } },
  });
  await runtime.shutdown();
  expect(events).toEqual(["server", "scripts", "browser", "store"]);
});

test("desktop shutdown attempts both listener stops when one fails", async () => {
  const events: string[] = [];
  const runtime = new ManagedDesktopRuntime({
    server: { stop: async () => { events.push("dashboard"); } },
    automationServer: { stop: async () => { events.push("automation"); throw new Error("automation stop failed"); } },
    admission: admission(),
    store: { listLaunches: () => [], close: () => { events.push("store"); } },
    launcher: { stop: async () => true },
  });

  await expect(runtime.shutdown()).rejects.toThrow("automation stop failed");
  expect(events.slice(0, 2).sort()).toEqual(["automation", "dashboard"]);
  expect(events.at(-1)).toBe("store");
});

test("desktop shutdown attempts every local browser after one stop throws and reports unconfirmed count", async () => {
  const attempted: string[] = [];
  const errors: string[] = [];
  const origError = console.error;
  console.error = (...args: unknown[]) => { errors.push(args.map(String).join(" ")); };
  try {
    const runtime = new ManagedDesktopRuntime({
      server: { stop: async () => {} },
      admission: admission(),
      store: {
        listLaunches: () => [{ profileId: "one" }, { profileId: "two" }],
        close: () => {},
      },
      launcher: {
        stop: async (id) => {
          attempted.push(id);
          if (id === "one") throw new Error("stop failed");
          return true;
        },
      },
    });
    expect(await runtime.shutdown()).toEqual({ unconfirmed: 1 });
    expect(attempted).toEqual(["one", "two"]);
    expect(errors.some((line) => line.startsWith("shutdown_stop_unconfirmed profile="))).toBe(true);
  } finally {
    console.error = origError;
  }
});

test("desktop shutdown closes store and reports unconfirmed count instead of blocking Quit forever", async () => {
  let storeClosed = false;
  const errors: string[] = [];
  const origError = console.error;
  console.error = (...args: unknown[]) => { errors.push(args.map(String).join(" ")); };
  try {
    const runtime = new ManagedDesktopRuntime({
      server: { stop: async () => {} },
      admission: admission(),
      store: { listLaunches: () => [{ profileId: "one" }], close: () => { storeClosed = true; } },
      launcher: { stop: async () => false },
    });
    expect(await runtime.shutdown()).toEqual({ unconfirmed: 1 });
    expect(storeClosed).toBe(true);
    expect(errors.some((line) => line.startsWith("shutdown_stop_unconfirmed profile="))).toBe(true);
  } finally {
    console.error = origError;
  }
});

test("desktop shutdown bounds a hung browser stop and continues to close remaining browsers within budget", async () => {
  expect(DESKTOP_SHUTDOWN_TIMEOUT_MS).toBe(60_000);
  expect(DESKTOP_STOP_TIMEOUT_MS).toBe(15_000);
  const stopped: string[] = [];
  let storeClosed = false;
  const errors: string[] = [];
  const origError = console.error;
  console.error = (...args: unknown[]) => { errors.push(args.map(String).join(" ")); };
  try {
    const started = Date.now();
    const runtime = new ManagedDesktopRuntime({
      server: { stop: async () => {} },
      admission: admission(),
      store: {
        listLaunches: () => [{ profileId: "hung-browser" }, { profileId: "healthy-browser" }],
        close: () => { storeClosed = true; },
      },
      launcher: {
        stop: async (id) => {
          if (id === "hung-browser") return new Promise<boolean>(() => {});
          stopped.push(id);
          return true;
        },
      },
      stopTimeoutMs: 40,
      shutdownTimeoutMs: 500,
    });
    const summary = await runtime.shutdown();
    expect(summary).toEqual({ unconfirmed: 1 });
    expect(Date.now() - started).toBeLessThan(400);
    expect(stopped).toEqual(["healthy-browser"]);
    expect(storeClosed).toBe(true);
    expect(errors.filter((line) => line.startsWith("shutdown_stop_unconfirmed profile="))).toHaveLength(1);
  } finally {
    console.error = origError;
  }
});

test("desktop shutdown counts remaining launches when the overall deadline expires before browser stops", async () => {
  let storeClosed = false;
  const errors: string[] = [];
  const origError = console.error;
  console.error = (...args: unknown[]) => { errors.push(args.map(String).join(" ")); };
  try {
    const runtime = new ManagedDesktopRuntime({
      server: { stop: async () => {} },
      admission: admission(1, 0),
      store: {
        listLaunches: () => [{ profileId: "alpha" }, { profileId: "beta" }],
        close: () => { storeClosed = true; },
      },
      launcher: { stop: async () => true },
      wait: (ms) => new Promise((resolve) => setTimeout(resolve, Math.min(ms, 10))),
      shutdownTimeoutMs: 30,
    });
    expect(await runtime.shutdown()).toEqual({ unconfirmed: 2 });
    expect(storeClosed).toBe(true);
    expect(errors.filter((line) => line.startsWith("shutdown_stop_unconfirmed profile="))).toHaveLength(2);
  } finally {
    console.error = origError;
  }
});

test("desktop shutdown emits unconfirmed count in shutdown-complete protocol and log", () => {
  const source = readFileSync(join(import.meta.dir, "cli.ts"), "utf8");
  expect(source).toContain("shutdown-complete unconfirmed=${summary.unconfirmed}");
  expect(source).toContain("unconfirmed: summary.unconfirmed");
});

test("the Windows installer stops a leftover sidecar before overwriting it", () => {
  const hooks = readFileSync(
    join(import.meta.dir, "src-tauri", "windows", "installer-hooks.nsh"),
    "utf8",
  );
  expect(hooks).toContain("!macro NSIS_HOOK_PREINSTALL");
  // A graceful attempt first, then force: a locked sidecar aborts the install.
  expect(hooks).toContain(`nsExec::Exec 'taskkill /IM "aliasmode-sidecar.exe"'`);
  expect(hooks).toContain(`nsExec::Exec 'taskkill /F /T /IM "aliasmode-sidecar.exe"'`);
  // An AI client can hold the MCP helper launcher open as well. It goes first, and without its
  // process tree: the helper may have started the desktop app.
  const helperKill = hooks.indexOf(`nsExec::Exec 'taskkill /F /IM "aliasmode-mcp.exe"'`);
  expect(helperKill).toBeGreaterThan(0);
  expect(helperKill).toBeLessThan(hooks.indexOf(`taskkill /IM "aliasmode-sidecar.exe"`));
  expect(hooks).not.toContain(`/T /IM "aliasmode-mcp.exe"`);
  // An update removes the Python runtime that earlier versions bundled.
  expect(hooks).toContain(`RMDir /r "$INSTDIR\\playwright\\python"`);
});
