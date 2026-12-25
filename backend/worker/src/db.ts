import { windowDays, type Asic, type Coin, type Firmware, type Mode, type Tier } from "./catalog.ts";
import type { Receipt } from "./validate.ts";

// Structural subset of the D1 binding shared by the Worker and SQLite tests.
export type BindValue = string | number | null;
export interface Result<T> {
  success: boolean;
  results: T[];
  meta: { changes: number };
}
export interface Statement {
  bind(...values: BindValue[]): Statement;
  first<T>(): Promise<T | null>;
  all<T>(): Promise<Result<T>>;
  run<T>(): Promise<Result<T>>;
}
export interface Database {
  prepare(sql: string): Statement;
  batch<T>(statements: Statement[]): Promise<Result<T>[]>;
}

export async function insertReceipt(db: Database, receipt: Receipt): Promise<boolean> {
  const wan = receipt.latency.wan_rtt_ms;
  const result = await db.prepare(`
    INSERT INTO asic_receipts (
      receipt_id, receipt_sha256, coin, captured_at, active_mining_sec,
      pool_slug, wan_latency_tier, wan_p50_ms, wan_p95_ms, raw_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT DO NOTHING`)
    .bind(
      receipt.receipt_id, receipt.receipt_sha256, receipt.coin, receipt.captured_at,
      receipt.active_mining_sec, receipt.pool_slug, receipt.wan_latency_tier,
      wan.samples ? wan.p50 : null, wan.samples ? wan.p95 : null, JSON.stringify(receipt),
    ).run();
  if (!result.success) throw new Error("Receipt insert failed");
  return result.meta.changes > 0;
}

export async function getReceipt(db: Database, id: string): Promise<Receipt | null> {
  const row = await db.prepare("SELECT raw_json FROM asic_receipts WHERE receipt_id = ?")
    .bind(id).first<{ raw_json: string }>();
  return row ? JSON.parse(row.raw_json) : null;
}

export interface Sample {
  coin: Coin;
  captured_at: number;
  active_mining_sec: number;
  pool_slug: string;
  wan_latency_tier: Tier;
  wan_p50_ms: number | null;
  wan_p95_ms: number | null;
  model: string;
  vendor: Asic["vendor"];
  wallet_hash_prefix: string;
  protocol_mode: Mode;
  nameplate_hs: number | null;
  proxy_verified_hs: number;
  submitted_lan: number;
  accepted: number;
  rejected: number;
  dropped_stale_local: number;
  dropped_duplicate_local: number;
  lost_during_outage: number;
  reduction_pct: number;
  firmware_family: Firmware["firmware_family"];
  firmware_string: string;
  ratio: number | null;
  ci_low: number | null;
  ci_high: number | null;
}

async function rows<T>(statement: Statement): Promise<T[]> {
  const result = await statement.all<T>();
  if (!result.success) throw new Error("D1 query failed");
  return result.results;
}

export function liveSamples(db: Database, now: number, coin: string | null, model: string | null = null,
                            family: string | null = null) {
  const where = ["captured_at >= ?"];
  const args: BindValue[] = [now - windowDays * 86400];
  for (const [column, value] of Object.entries({ coin, model, firmware_family: family })) {
    if (value !== null) {
      where.push(column + " = ?");
      args.push(value);
    }
  }
  return rows<Sample>(db.prepare(`
    SELECT coin, captured_at, active_mining_sec, pool_slug, wan_latency_tier, wan_p50_ms,
           wan_p95_ms, model, vendor, wallet_hash_prefix, protocol_mode, nameplate_hs,
           proxy_verified_hs, submitted_lan, accepted, rejected, dropped_stale_local,
           dropped_duplicate_local, lost_during_outage, reduction_pct,
           firmware_family, firmware_string, ratio, ci_low, ci_high
    FROM receipts WHERE ${where.join(" AND ")} ORDER BY captured_at, receipt_id`).bind(...args));
}

export function asicCatalog(db: Database) {
  return rows<Asic>(db.prepare("SELECT * FROM asic_catalog ORDER BY rowid"));
}

export function firmwareCatalog(db: Database) {
  return rows<Firmware>(db.prepare("SELECT * FROM firmware_catalog ORDER BY rowid"));
}

export interface WaitlistEntry {
  email: string;
  fleet_tier: string;
  interests: string[];
  models_note: string;
  source: string;
}

export async function insertWaitlistEntry(db: Database, entry: WaitlistEntry, createdAt: string): Promise<boolean> {
  const result = await db.prepare(`
    INSERT INTO pro_waitlist (email, fleet_tier, interests, models_note, source, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(email) DO NOTHING`)
    .bind(
      entry.email,
      entry.fleet_tier,
      JSON.stringify(entry.interests),
      entry.models_note,
      entry.source,
      createdAt,
    ).run();
  if (!result.success) throw new Error("Waitlist insert failed");
  return result.meta.changes > 0;
}
