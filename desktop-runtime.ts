import type { LifecycleAdmissionController } from "./lifecycle-admission.ts";
import { createHash } from "node:crypto";
import { closeAllMihomoRelays } from "./mihomo-runtime.ts";

export const DESKTOP_PROTOCOL = "aliasmode-desktop-v1";
export const DESKTOP_SHUTDOWN_TIMEOUT_MS = 60_000;
export const DESKTOP_STOP_TIMEOUT_MS = 15_000;
const NONCE_RE = /^[a-f0-9]{64}$/;

export interface DesktopHealthMetadata {
  version: string;
  root: string;
  instance: string;
}

export interface DesktopReadyRecord {
  protocol: typeof DESKTOP_PROTOCOL;
  event: "ready";
  nonce: string;
  pid: number;
  port: number;
}

interface ManagedServer {
  stop(closeActiveConnections?: boolean): void | Promise<void>;
  stopScripts?(): Promise<void>;
}

interface ManagedStore {
  listLaunches(): Array<{ profileId: string }>;
  close(): void;
}

interface ManagedLauncher {
  stop(profileId: string): Promise<boolean>;
}

export interface ManagedDesktopRuntimeOptions {
  server: ManagedServer;
  automationServer?: ManagedServer;
  admission: LifecycleAdmissionController;
  store: ManagedStore;
  launcher: ManagedLauncher;
  stopInbox?: () => void | Promise<void>;
  wait?: (ms: number) => Promise<void>;
  /** Whole-shutdown budget. A hung browser teardown must not hold Quit for minutes. */
  shutdownTimeoutMs?: number;
  /** Per-browser budget inside shutdown; unconfirmed browsers are counted, not fatal. */
  stopTimeoutMs?: number;
}

export interface DesktopShutdownSummary {
  /** Launches whose teardown could not be confirmed within the budget. */
  unconfirmed: number;
}

function shortProfileHash(profileId: string): string {
  return createHash("sha256").update(profileId).digest("hex").slice(0, 8);
}

export function agentControlNonce(
  env: Record<string, string | undefined>,
): string | null {
  const nonce = env.ALIASMODE_AGENT_NONCE;
  if (nonce === undefined) return null;
  if (!NONCE_RE.test(nonce)) {
    throw new Error("ALIASMODE_AGENT_NONCE must be 64 lowercase hexadecimal characters");
  }
  return nonce;
}

export function desktopHealthMetadata(
  env: Record<string, string | undefined>,
  root: string | undefined,
): DesktopHealthMetadata | null {
  const desktop = env.ALIASMODE_DESKTOP_NONCE !== undefined || root !== undefined;
  if (!desktop) return null;
  const instance = env.ALIASMODE_DESKTOP_NONCE ?? "";
  const version = env.ALIASMODE_DESKTOP_VERSION ?? "";
  if (!NONCE_RE.test(instance)) throw new Error("ALIASMODE_DESKTOP_NONCE must be 64 lowercase hexadecimal characters");
  if (!version.trim()) throw new Error("ALIASMODE_DESKTOP_VERSION is required in desktop mode");
  if (!root) throw new Error("--desktop-root is required in desktop mode");
  return { instance, version: version.trim(), root };
}

export function desktopReadyRecord(nonce: string, port: number, pid = process.pid): DesktopReadyRecord {
  if (!NONCE_RE.test(nonce)) throw new Error("desktop readiness nonce is invalid");
  if (!Number.isInteger(port) || port < 1 || port > 65_535) throw new Error("desktop readiness port is invalid");
  if (!Number.isInteger(pid) || pid < 1) throw new Error("desktop readiness pid is invalid");
  return { protocol: DESKTOP_PROTOCOL, event: "ready", nonce, pid, port };
}

export function isDesktopShutdownCommand(line: string, nonce: string): boolean {
  if (!NONCE_RE.test(nonce)) return false;
  try {
    const value = JSON.parse(line) as Record<string, unknown>;
    return value.protocol === DESKTOP_PROTOCOL && value.command === "shutdown" && value.nonce === nonce;
  } catch {
    return false;
  }
}

async function beforeDeadline<T>(pending: Promise<T>, deadline: number): Promise<T> {
  const remaining = deadline - Date.now();
  if (remaining <= 0) throw new Error("desktop shutdown deadline expired");
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expired = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error("desktop shutdown deadline expired")), remaining);
  });
  try {
    return await Promise.race([pending, expired]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function stopServers(servers: ManagedServer[]): Promise<void> {
  const results = await Promise.allSettled(
    servers.map((server) => Promise.resolve().then(() => server.stop(false))),
  );
  const failure = results.find((result) => result.status === "rejected");
  if (failure?.status === "rejected") throw failure.reason;
}

export class ManagedDesktopRuntime {
  private shutdownInFlight: Promise<DesktopShutdownSummary> | null = null;

  constructor(private readonly options: ManagedDesktopRuntimeOptions) {}

  shutdown(): Promise<DesktopShutdownSummary> {
    if (!this.shutdownInFlight) this.shutdownInFlight = this.runShutdown();
    return this.shutdownInFlight;
  }

  private async runShutdown(): Promise<DesktopShutdownSummary> {
    const {
      server,
      automationServer,
      admission,
      store,
      launcher,
      stopInbox = () => {},
      wait = (ms) => new Promise<void>((resolve) => setTimeout(resolve, ms)),
      shutdownTimeoutMs = DESKTOP_SHUTDOWN_TIMEOUT_MS,
      stopTimeoutMs = DESKTOP_STOP_TIMEOUT_MS,
    } = this.options;

    const deadline = Date.now() + shutdownTimeoutMs;
    const failed = new Set<string>();
    const markUnconfirmed = (profileId: string) => {
      if (failed.has(profileId)) return;
      failed.add(profileId);
      console.error(`shutdown_stop_unconfirmed profile=${shortProfileHash(profileId)}`);
    };
    let failure: unknown;
    try {
      await beforeDeadline(stopServers([
        server,
        ...(automationServer ? [automationServer] : []),
      ]), deadline);
      await beforeDeadline(server.stopScripts?.() ?? Promise.resolve(), deadline);
      try {
        await beforeDeadline(Promise.resolve(stopInbox()), deadline);
      } catch (error) {
        failure ??= error;
      }
      while (admission.stats().inFlight > 0 || admission.stats().queued > 0) {
        if (Date.now() >= deadline) throw new Error("lifecycle requests did not settle before desktop shutdown");
        await wait(25);
      }

      // Normal Quit closes every browser. A browser whose teardown cannot be
      // confirmed (stopped/unresponsive owner) must not hold the whole shutdown:
      // bound each stop, log it, and report the count in shutdown-complete.
      for (const { profileId } of store.listLaunches()) {
        const stopDeadline = Math.min(deadline, Date.now() + stopTimeoutMs);
        let confirmed = false;
        try {
          confirmed = await beforeDeadline(launcher.stop(profileId), stopDeadline) === true;
        } catch {
          confirmed = false;
        }
        if (!confirmed) markUnconfirmed(profileId);
      }
      return { unconfirmed: failed.size };
    } catch (error) {
      failure ??= error;
      if (isDeadlineError(error)) {
        try {
          for (const { profileId } of store.listLaunches()) markUnconfirmed(profileId);
        } catch {}
      }
    } finally {
      closeAllMihomoRelays(true);
      try {
        store.close();
      } catch (error) {
        failure ??= error;
      }
    }

    if (failure && !isDeadlineError(failure)) {
      throw failure;
    }
    // An expired deadline still resolves: every remaining browser is counted as
    // unconfirmed and logged, and the supervisor must see a shutdown-complete event.
    return { unconfirmed: failed.size };
  }
}

function isDeadlineError(error: unknown): boolean {
  return error instanceof Error && (
    error.message === "desktop shutdown deadline expired"
    || error.message === "lifecycle requests did not settle before desktop shutdown"
  );
}
