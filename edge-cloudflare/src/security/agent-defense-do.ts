/**
 * Sharded SQLite-Backed Durable Object for Standalone Edge Anti-Agent Defense.
 *
 * Sharding model:
 * - Per-actor state: `env.AGENT_DEFENSE_DO.getByName("actor:" + actorHash)`
 * - Global policy store: `env.AGENT_DEFENSE_DO.getByName("policy:global")`
 *
 * Cloudflare Durable Objects best practices:
 * - `ctx.blockConcurrencyWhile(...)` used ONLY inside constructor for SQLite schema creation.
 * - Typed RPC methods (no legacy `fetch()`).
 * - All state persisted directly to synchronous SQLite (`this.ctx.storage.sql.exec`) with
 *   zero `await` boundaries between related writes.
 */
import { DurableObject } from "cloudflare:workers";
import {
  computeDefenseAction,
  DEFAULT_DEFENSE_POLICY,
  EVONET_SECURITY_SCHEMA,
  normalizeDefensePolicy,
  randomHex,
  sanitizePathPattern,
  type ActorDefenseSnapshot,
  type DefenseAction,
  type DefensePolicyV1,
  type RecordSignalInput,
  type SecurityEventCategory,
  type SecurityEventV1,
} from "./contracts";

const MAX_EVENTS_PER_ACTOR = 50;
const BLOCK_DURATION_MS = 15 * 60_000;
const RECON_BURST_FIRST_CROSS_BONUS = 30;
const RECON_BURST_CONTINUED_BONUS = 25;

type ActorStateRow = {
  id: number;
  actor_hash: string;
  risk_score: number;
  canary_hits: number;
  recon_4xx_count: number;
  blocked_until_ms: number;
  updated_at_ms: number;
};

type ProbePathRow = {
  path_key: string;
  first_seen_ms: number;
  last_seen_ms: number;
  hit_count: number;
};

type CountRow = {
  cnt: number;
};

type SecurityEventRow = {
  event_id: string;
  ts_utc: string;
  category: string;
  risk_delta: number;
  total_risk: number;
  action: string;
  path_pattern: string;
  evidence_digest: string;
  created_at_ms: number;
};

type PolicyStoreRow = {
  policy_json: string;
  updated_at_ms: number;
};

function applyExponentialDecay(
  riskScore: number,
  updatedAtMs: number,
  nowMs: number,
  halfLifeSeconds: number
): number {
  if (!Number.isFinite(riskScore) || riskScore <= 0) return 0;
  if (!Number.isFinite(updatedAtMs) || updatedAtMs <= 0 || nowMs <= updatedAtMs) {
    return Math.round(riskScore * 100) / 100;
  }
  const elapsedSeconds = (nowMs - updatedAtMs) / 1000;
  const halfLife = Math.max(30, halfLifeSeconds);
  const decayed = riskScore * Math.pow(0.5, elapsedSeconds / halfLife);
  if (decayed < 0.01) return 0;
  return Math.round(decayed * 100) / 100;
}

export class AgentDefenseDO extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS actor_state (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          actor_hash TEXT NOT NULL,
          risk_score REAL NOT NULL DEFAULT 0,
          canary_hits INTEGER NOT NULL DEFAULT 0,
          recon_4xx_count INTEGER NOT NULL DEFAULT 0,
          blocked_until_ms INTEGER NOT NULL DEFAULT 0,
          updated_at_ms INTEGER NOT NULL DEFAULT 0
        )
      `);
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS probe_paths (
          path_key TEXT PRIMARY KEY,
          first_seen_ms INTEGER NOT NULL,
          last_seen_ms INTEGER NOT NULL,
          hit_count INTEGER NOT NULL DEFAULT 1
        )
      `);
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS security_events (
          event_id TEXT PRIMARY KEY,
          ts_utc TEXT NOT NULL,
          category TEXT NOT NULL,
          risk_delta REAL NOT NULL,
          total_risk REAL NOT NULL,
          action TEXT NOT NULL,
          path_pattern TEXT NOT NULL,
          evidence_digest TEXT NOT NULL,
          created_at_ms INTEGER NOT NULL
        )
      `);
      this.ctx.storage.sql.exec(`
        CREATE INDEX IF NOT EXISTS idx_security_events_created
        ON security_events (created_at_ms DESC)
      `);
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS policy_store (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          policy_json TEXT NOT NULL,
          updated_at_ms INTEGER NOT NULL
        )
      `);
    });
  }

  private loadActorStateRow(): ActorStateRow | null {
    const rows = this.ctx.storage.sql
      .exec<ActorStateRow>(
        "SELECT id, actor_hash, risk_score, canary_hits, recon_4xx_count, blocked_until_ms, updated_at_ms FROM actor_state WHERE id = 1"
      )
      .toArray();
    return rows.length > 0 ? rows[0] : null;
  }

  private pruneExpiredProbePaths(nowMs: number, windowSeconds: number): void {
    const cutoffMs = nowMs - Math.max(30, windowSeconds) * 1000;
    this.ctx.storage.sql.exec("DELETE FROM probe_paths WHERE last_seen_ms < ?", cutoffMs);
  }

  private countDistinctProbePaths(): number {
    const rows = this.ctx.storage.sql.exec<CountRow>("SELECT COUNT(*) AS cnt FROM probe_paths").toArray();
    return rows.length > 0 ? Number(rows[0].cnt || 0) : 0;
  }

  private loadRecentEvents(actorHash: string): SecurityEventV1[] {
    const rows = this.ctx.storage.sql
      .exec<SecurityEventRow>(
        `SELECT event_id, ts_utc, category, risk_delta, total_risk, action, path_pattern, evidence_digest, created_at_ms
         FROM security_events
         ORDER BY created_at_ms DESC, rowid DESC
         LIMIT ?`,
        MAX_EVENTS_PER_ACTOR
      )
      .toArray();
    return rows.map((row) => ({
      schema: EVONET_SECURITY_SCHEMA,
      event_id: row.event_id,
      ts_utc: row.ts_utc,
      source: "cloudflare_edge",
      actor_hash: actorHash,
      category: row.category as SecurityEventCategory,
      risk_delta: Number(row.risk_delta),
      total_risk: Number(row.total_risk),
      action: row.action as DefenseAction,
      path_pattern: row.path_pattern,
      evidence_digest: row.evidence_digest,
    }));
  }

  async inspectActor(
    actorHash: string,
    nowMs: number,
    policyInput: DefensePolicyV1
  ): Promise<ActorDefenseSnapshot> {
    const policy = normalizeDefensePolicy(policyInput);
    const now = Number.isFinite(nowMs) ? Math.floor(nowMs) : Date.now();

    this.pruneExpiredProbePaths(now, policy.window_seconds);

    const row = this.loadActorStateRow();
    let riskScore = 0;
    let canaryHits = 0;
    let recon4xxCount = 0;
    let blockedUntilMs = 0;

    if (row) {
      riskScore = applyExponentialDecay(
        Number(row.risk_score),
        Number(row.updated_at_ms),
        now,
        policy.decay_half_life_seconds
      );
      canaryHits = Number(row.canary_hits || 0);
      recon4xxCount = Number(row.recon_4xx_count || 0);
      blockedUntilMs = Number(row.blocked_until_ms || 0) > now ? Number(row.blocked_until_ms) : 0;

      if (Math.abs(riskScore - Number(row.risk_score)) >= 0.01 || blockedUntilMs !== Number(row.blocked_until_ms)) {
        this.ctx.storage.sql.exec(
          "UPDATE actor_state SET risk_score = ?, blocked_until_ms = ?, updated_at_ms = ? WHERE id = 1",
          riskScore,
          blockedUntilMs,
          now
        );
      }
    }

    const distinctProbePaths = this.countDistinctProbePaths();
    const action = computeDefenseAction(riskScore, blockedUntilMs, now, actorHash, policy);
    const recentEvents = this.loadRecentEvents(actorHash);

    return {
      actor_hash: actorHash,
      risk_score: riskScore,
      action,
      canary_hits: canaryHits,
      recon_4xx_count: recon4xxCount,
      distinct_probe_paths: distinctProbePaths,
      blocked_until_ms: blockedUntilMs,
      recent_events: recentEvents,
    };
  }

  async recordSignal(input: RecordSignalInput): Promise<ActorDefenseSnapshot> {
    const policy = normalizeDefensePolicy(input.policy);
    const now = Number.isFinite(input.nowMs) ? Math.floor(input.nowMs) : Date.now();
    const actorHash = String(input.actorHash || "").trim().toLowerCase();
    const pathPattern = sanitizePathPattern(input.pathPattern);
    const evidenceDigest = String(input.evidenceDigest || "")
      .replace(/[^a-f0-9]/gi, "")
      .slice(0, 64)
      .toLowerCase();

    this.pruneExpiredProbePaths(now, policy.window_seconds);

    const row = this.loadActorStateRow();
    const baseRisk = row
      ? applyExponentialDecay(
          Number(row.risk_score),
          Number(row.updated_at_ms),
          now,
          policy.decay_half_life_seconds
        )
      : 0;
    let canaryHits = row ? Number(row.canary_hits || 0) : 0;
    let recon4xxCount = row ? Number(row.recon_4xx_count || 0) : 0;
    let blockedUntilMs = row && Number(row.blocked_until_ms || 0) > now ? Number(row.blocked_until_ms) : 0;

    let effectiveDelta = Math.max(0, Number.isFinite(input.riskDelta) ? input.riskDelta : 0);

    if (input.is4xxRecon) {
      recon4xxCount += 1;
      const existingProbe = this.ctx.storage.sql
        .exec<ProbePathRow>(
          "SELECT path_key, first_seen_ms, last_seen_ms, hit_count FROM probe_paths WHERE path_key = ?",
          pathPattern
        )
        .toArray();

      if (existingProbe.length > 0) {
        this.ctx.storage.sql.exec(
          "UPDATE probe_paths SET last_seen_ms = ?, hit_count = hit_count + 1 WHERE path_key = ?",
          now,
          pathPattern
        );
        effectiveDelta = 0;
      } else {
        this.ctx.storage.sql.exec(
          "INSERT INTO probe_paths (path_key, first_seen_ms, last_seen_ms, hit_count) VALUES (?, ?, ?, 1)",
          pathPattern,
          now,
          now
        );
        const distinctNow = this.countDistinctProbePaths();
        if (distinctNow === policy.recon_distinct_4xx_threshold) {
          effectiveDelta += RECON_BURST_FIRST_CROSS_BONUS;
        } else if (distinctNow > policy.recon_distinct_4xx_threshold) {
          effectiveDelta += RECON_BURST_CONTINUED_BONUS;
        }
      }
    }

    if (input.category === "canary_hit") {
      canaryHits += 1;
    }

    const totalRisk = Math.min(1000, Math.round((baseRisk + effectiveDelta) * 100) / 100);
    if (totalRisk >= policy.block_threshold) {
      blockedUntilMs = Math.max(blockedUntilMs, now + BLOCK_DURATION_MS);
    }

    const action = computeDefenseAction(totalRisk, blockedUntilMs, now, actorHash, policy);

    this.ctx.storage.sql.exec(
      `INSERT INTO actor_state (id, actor_hash, risk_score, canary_hits, recon_4xx_count, blocked_until_ms, updated_at_ms)
       VALUES (1, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         actor_hash = excluded.actor_hash,
         risk_score = excluded.risk_score,
         canary_hits = excluded.canary_hits,
         recon_4xx_count = excluded.recon_4xx_count,
         blocked_until_ms = excluded.blocked_until_ms,
         updated_at_ms = excluded.updated_at_ms`,
      actorHash,
      totalRisk,
      canaryHits,
      recon4xxCount,
      blockedUntilMs,
      now
    );

    if (effectiveDelta > 0 || input.category !== "recon_burst") {
      const eventId = `sec_${now.toString(36)}_${randomHex(6)}`;
      const tsUtc = new Date(now).toISOString();
      this.ctx.storage.sql.exec(
        `INSERT INTO security_events (
           event_id, ts_utc, category, risk_delta, total_risk, action, path_pattern, evidence_digest, created_at_ms
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        eventId,
        tsUtc,
        input.category,
        effectiveDelta,
        totalRisk,
        action,
        pathPattern,
        evidenceDigest,
        now
      );
      this.ctx.storage.sql.exec(
        `DELETE FROM security_events
         WHERE event_id NOT IN (
           SELECT event_id FROM security_events
           ORDER BY created_at_ms DESC, rowid DESC
           LIMIT ?
         )`,
        MAX_EVENTS_PER_ACTOR
      );
    }

    const distinctProbePaths = this.countDistinctProbePaths();
    const recentEvents = this.loadRecentEvents(actorHash);

    return {
      actor_hash: actorHash,
      risk_score: totalRisk,
      action,
      canary_hits: canaryHits,
      recon_4xx_count: recon4xxCount,
      distinct_probe_paths: distinctProbePaths,
      blocked_until_ms: blockedUntilMs,
      recent_events: recentEvents,
    };
  }

  async resetActor(actorHash: string): Promise<{ reset: true; actor_hash: string }> {
    this.ctx.storage.sql.exec("DELETE FROM actor_state");
    this.ctx.storage.sql.exec("DELETE FROM probe_paths");
    this.ctx.storage.sql.exec("DELETE FROM security_events");
    return { reset: true, actor_hash: String(actorHash || "").trim().toLowerCase() };
  }

  async getPolicy(): Promise<DefensePolicyV1> {
    const rows = this.ctx.storage.sql
      .exec<PolicyStoreRow>("SELECT policy_json, updated_at_ms FROM policy_store WHERE id = 1")
      .toArray();
    if (rows.length > 0) {
      try {
        const parsed = JSON.parse(rows[0].policy_json) as Partial<DefensePolicyV1>;
        return normalizeDefensePolicy(parsed);
      } catch {
        // Fall through to safe default policy if stored JSON is corrupted
      }
    }
    return normalizeDefensePolicy(null, DEFAULT_DEFENSE_POLICY);
  }

  async setPolicy(partial: Partial<DefensePolicyV1>): Promise<DefensePolicyV1> {
    const current = await this.getPolicy();
    const nextPolicy = normalizeDefensePolicy(partial, current);
    const now = Date.now();
    this.ctx.storage.sql.exec(
      `INSERT INTO policy_store (id, policy_json, updated_at_ms)
       VALUES (1, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         policy_json = excluded.policy_json,
         updated_at_ms = excluded.updated_at_ms`,
      JSON.stringify(nextPolicy),
      now
    );
    return nextPolicy;
  }
}
