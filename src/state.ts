/**
 * Per-session plans and process-wide statistics.
 *
 * Plans are intentionally in memory: they describe the next model call only.
 * Statistics are persisted with the plugin storage so the user can inspect the
 * effect of the proxy after a restart (`proxy_status` tool).
 */

import type { Plan } from "./policy.ts";

export interface SessionState {
  plan?: Plan;
  /** Set by `/proxy-escalate` or the `proxy_route` tool: one request skips local. */
  forcedExternal: boolean;
  /** Set by the `proxy_route` tool: serve the next request with this route. */
  forcedRoute?: "local" | "external";
  /** Next primary request is served by the local model via HTTP reroute. */
  localRedirect?: boolean;
  lastUserText?: string;
  /** The last prompt text that was classified, and when. */
  plannedText?: string;
  plannedAt?: number;
  updatedAt: number;
}

export interface Stats {
  version: 1;
  since: string;
  intercepted: number;
  passed: number;
  compressed: number;
  localAnswers: number;
  localCalls: number;
  localFailures: number;
  localLatencyMs: number;
  tokensBefore: number;
  tokensAfter: number;
  secrets: Record<string, number>;
}

function emptyStats(): Stats {
  return {
    version: 1,
    since: new Date().toISOString(),
    intercepted: 0,
    passed: 0,
    compressed: 0,
    localAnswers: 0,
    localCalls: 0,
    localFailures: 0,
    localLatencyMs: 0,
    tokensBefore: 0,
    tokensAfter: 0,
    secrets: {},
  };
}

export interface StorageLike {
  get(key: string): Promise<unknown>;
  set(key: string, value: unknown): Promise<void>;
}

const MAX_SESSIONS = 200;

export class ProxyState {
  private readonly sessions = new Map<string, SessionState>();
  private readonly storage?: StorageLike;
  stats: Stats = emptyStats();
  private dirty = false;
  private timer: ReturnType<typeof setInterval> | undefined;

  constructor(storage?: StorageLike) {
    this.storage = storage;
  }

  async load(): Promise<void> {
    if (!this.storage) return;
    try {
      const stored = (await this.storage.get("stats")) as Stats | undefined;
      if (stored && stored.version === 1) this.stats = { ...emptyStats(), ...stored };
    } catch {
      // Stats are best-effort; never block startup on them.
    }
    this.timer = setInterval(() => void this.flush(), 30_000);
    // Do not keep the process alive just for the timer.
    this.timer.unref?.();
  }

  async flush(): Promise<void> {
    if (!this.storage || !this.dirty) return;
    this.dirty = false;
    try {
      await this.storage.set("stats", this.stats);
    } catch {
      // ignore
    }
  }

  dispose(): void {
    if (this.timer) clearInterval(this.timer);
    void this.flush();
  }

  private touch(sessionID: string): SessionState {
    const existing = this.sessions.get(sessionID);
    if (existing) {
      existing.updatedAt = Date.now();
      return existing;
    }
    const created: SessionState = { forcedExternal: false, updatedAt: Date.now() };
    this.sessions.set(sessionID, created);
    if (this.sessions.size > MAX_SESSIONS) {
      // Drop the oldest entry; plans are short-lived anyway.
      const oldest = [...this.sessions.entries()].sort((a, b) => a[1].updatedAt - b[1].updatedAt)[0];
      if (oldest) this.sessions.delete(oldest[0]);
    }
    return created;
  }

  get(sessionID: string): SessionState {
    return this.sessions.get(sessionID) ?? { forcedExternal: false, updatedAt: 0 };
  }

  setPlan(sessionID: string, plan: Plan): void {
    const state = this.touch(sessionID);
    state.plan = plan;
  }

  takePlan(sessionID: string): Plan | undefined {
    const state = this.sessions.get(sessionID);
    if (!state) return undefined;
    const plan = state.plan;
    state.plan = undefined;
    return plan;
  }

  setLastUserText(sessionID: string, text: string): void {
    this.touch(sessionID).lastUserText = text;
  }

  getLastUserText(sessionID: string): string | undefined {
    return this.sessions.get(sessionID)?.lastUserText;
  }

  /** True when this exact prompt was already classified recently. */
  alreadyPlanned(sessionID: string, text: string, ttlMs = 60_000): boolean {
    const state = this.sessions.get(sessionID);
    if (!state?.plannedText || state.plannedText !== text) return false;
    return Date.now() - (state.plannedAt ?? 0) < ttlMs;
  }

  markPlanned(sessionID: string, text: string): void {
    const state = this.touch(sessionID);
    state.plannedText = text;
    state.plannedAt = Date.now();
  }

  forceExternalOnce(sessionID: string): void {
    this.touch(sessionID).forcedExternal = true;
  }

  takeForcedExternal(sessionID: string): boolean {
    const state = this.sessions.get(sessionID);
    if (!state?.forcedExternal) return false;
    state.forcedExternal = false;
    return true;
  }

  forceRouteOnce(sessionID: string, route: "local" | "external" | "auto"): void {
    const state = this.touch(sessionID);
    if (route === "auto") {
      state.forcedRoute = undefined;
      return;
    }
    state.forcedRoute = route;
  }

  takeForcedRoute(sessionID: string): "local" | "external" | undefined {
    const state = this.sessions.get(sessionID);
    const route = state?.forcedRoute;
    if (state) state.forcedRoute = undefined;
    return route;
  }

  setLocalRedirect(sessionID: string, value: boolean): void {
    this.touch(sessionID).localRedirect = value;
  }

  takeLocalRedirect(sessionID: string): boolean {
    const state = this.sessions.get(sessionID);
    const value = Boolean(state?.localRedirect);
    if (state) state.localRedirect = false;
    return value;
  }

  recordIntercepted(): void {
    this.stats.intercepted += 1;
    this.dirty = true;
  }

  recordPass(): void {
    this.stats.passed += 1;
    this.dirty = true;
  }

  recordCompression(before: number, after: number): void {
    this.stats.compressed += 1;
    this.stats.tokensBefore += before;
    this.stats.tokensAfter += after;
    this.dirty = true;
  }

  recordLocalAnswer(): void {
    this.stats.localAnswers += 1;
    this.dirty = true;
  }

  recordLocalCall(latencyMs: number, failed: boolean): void {
    this.stats.localCalls += 1;
    if (failed) this.stats.localFailures += 1;
    else this.stats.localLatencyMs += latencyMs;
    this.dirty = true;
  }

  recordSecrets(hits: Record<string, number>): void {
    for (const [kind, n] of Object.entries(hits)) {
      if (!n) continue;
      this.stats.secrets[kind] = (this.stats.secrets[kind] ?? 0) + n;
      this.dirty = true;
    }
  }

  summary() {
    const s = this.stats;
    const saved = Math.max(0, s.tokensBefore - s.tokensAfter);
    const savedPct = s.tokensBefore ? Math.round((saved / s.tokensBefore) * 100) : 0;
    const avgLatency = s.localCalls - s.localFailures > 0
      ? Math.round(s.localLatencyMs / (s.localCalls - s.localFailures))
      : 0;
    return {
      since: s.since,
      intercepted: s.intercepted,
      passed: s.passed,
      compressed: s.compressed,
      localAnswers: s.localAnswers,
      localCalls: s.localCalls,
      localFailures: s.localFailures,
      avgLocalLatencyMs: avgLatency,
      tokensBefore: s.tokensBefore,
      tokensAfter: s.tokensAfter,
      tokensSaved: saved,
      tokensSavedPct: savedPct,
      secrets: s.secrets,
    };
  }
}
