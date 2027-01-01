import { classifyTuning, lookupNameplateHs, modelAliases, normalizeModel, windowDays, type Asic, type Coin, type Firmware, type Mode, type Tier, type TuningBucket } from "./catalog.ts";
import { hasMatchedCoverage, type Receipt } from "./validate.ts";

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
  const isV2 = receipt.schema_version === "nrgasic.audit.v2" && Array.isArray(receipt.models) && receipt.models.length > 0;
  const proxyHash = isV2 ? (receipt.proxy_hash_prefix ?? "") : "";
  const intervalSec = isV2 ? (receipt.interval?.interval_sec ?? receipt.models?.[0]?.interval_sec ?? null) : null;

  const result = await db.prepare(`
    INSERT INTO asic_receipts (
      receipt_id, receipt_sha256, schema_version, proxy_hash_prefix, interval_sec,
      coin, captured_at, active_mining_sec, pool_slug, wan_latency_tier, wan_p50_ms, wan_p95_ms, raw_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT DO NOTHING`)
    .bind(
      receipt.receipt_id, receipt.receipt_sha256, receipt.schema_version, proxyHash, intervalSec,
      receipt.coin, receipt.captured_at, receipt.active_mining_sec, receipt.pool_slug, receipt.wan_latency_tier,
      wan.samples ? wan.p50 : null, wan.samples ? wan.p95 : null, JSON.stringify(receipt),
    ).run();
  if (!result.success) throw new Error("Receipt insert failed");
  if (result.meta.changes === 0) return false;

  const catalogRows = await asicCatalog(db);
  const catalogMap = new Map(catalogRows.map(a => [`${a.coin}:${normalizeModel(a.model)}`, a]));
  const stmts: Statement[] = [];

  if (isV2 && receipt.models) {
    for (let idx = 0; idx < receipt.models.length; idx++) {
      const m = receipt.models[idx];
      const canonModel = normalizeModel(m.model);
      const nameplateHs = lookupNameplateHs(receipt.coin, canonModel, catalogMap);
      const { pctOfNameplate, tuningBucket } = classifyTuning({
        proxyVerifiedHs: m.proxy_verified_hs,
        workerCount: m.worker_count,
        nameplateHs,
        steadyState: m.steady_state,
      });
      const submittedLan = m.delta_shares_submitted_lan
        ?? (m.delta_shares_accepted + m.delta_shares_rejected + m.delta_shares_saved);
      const bwReduction = typeof m.bandwidth_reduction_pct === "number"
        ? m.bandwidth_reduction_pct
        : receipt.bandwidth.reduction_pct;
      const fullSteady = m.steady_state && hasMatchedCoverage(m.worker_count, m.asic_api_covered_workers);
      const obsDevFee = fullSteady ? (m.observed_devfee_pct ?? m.hidden_fee_pct ?? null) : null;

      stmts.push(db.prepare(`
        INSERT INTO asic_samples (
          receipt_id, sample_idx, model, vendor, wallet_hash_prefix, proxy_hash_prefix,
          protocol_mode, worker_count, asic_api_covered_workers, steady_state,
          nameplate_hs, proxy_verified_hs, asic_reported_hs, pct_of_nameplate, tuning_bucket,
          interval_sec, delta_shares_submitted_lan, delta_shares_accepted,
          delta_shares_rejected, delta_shares_saved, delta_bytes_in, delta_bytes_out,
          submitted_lan, accepted, rejected, dropped_stale_local, dropped_duplicate_local,
          lost_during_outage, reduction_pct
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
        .bind(
          receipt.receipt_id, idx, canonModel, m.vendor, receipt.asic.wallet_hash_prefix, proxyHash,
          receipt.protocol_mode, m.worker_count, m.asic_api_covered_workers, m.steady_state ? 1 : 0,
          nameplateHs, m.proxy_verified_hs, m.asic_reported_hs, pctOfNameplate, tuningBucket,
          m.interval_sec, submittedLan, m.delta_shares_accepted,
          m.delta_shares_rejected, m.delta_shares_saved, m.delta_bytes_in, m.delta_bytes_out,
          submittedLan, m.delta_shares_accepted, m.delta_shares_rejected, m.delta_shares_saved, 0,
          0, bwReduction,
        ));
      stmts.push(db.prepare(`
        INSERT INTO firmware_observations (
          receipt_id, sample_idx, firmware_family, firmware_string,
          advertised_devfee_pct, observed_devfee_pct, ratio, ci_low, ci_high
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
        .bind(
          receipt.receipt_id, idx, m.firmware_family, m.firmware_string,
          m.advertised_devfee_pct ?? null, obsDevFee,
          fullSteady ? (m.hidden_fee?.ratio ?? null) : null,
          fullSteady ? (m.hidden_fee?.ci_low ?? null) : null,
          fullSteady ? (m.hidden_fee?.ci_high ?? null) : null,
        ));
    }
  } else {
    const canonModel = normalizeModel(receipt.asic.model);
    const isMixedV1 = Boolean((receipt.asic as Record<string, unknown>).model_counts);
    const nameplateHs = receipt.asic.nameplate_hs ?? lookupNameplateHs(receipt.coin, canonModel, catalogMap);
    const pctV1 = (!isMixedV1 && receipt.worker_count > 0 && nameplateHs && nameplateHs > 0 && receipt.hashrate.proxy_verified_hs > 0)
      ? Math.round(((receipt.hashrate.proxy_verified_hs / receipt.worker_count) / nameplateHs) * 10000) / 100
      : null;
    const apiCovered = receipt.hashrate.asic_reported_hs !== null ? receipt.worker_count : 0;

    stmts.push(db.prepare(`
      INSERT INTO asic_samples (
        receipt_id, sample_idx, model, vendor, wallet_hash_prefix, proxy_hash_prefix,
        protocol_mode, worker_count, asic_api_covered_workers, steady_state,
        nameplate_hs, proxy_verified_hs, asic_reported_hs, pct_of_nameplate, tuning_bucket,
        interval_sec, delta_shares_submitted_lan, delta_shares_accepted,
        delta_shares_rejected, delta_shares_saved, delta_bytes_in, delta_bytes_out,
        submitted_lan, accepted, rejected, dropped_stale_local, dropped_duplicate_local,
        lost_during_outage, reduction_pct
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .bind(
        receipt.receipt_id, 0, receipt.asic.model, receipt.asic.vendor, receipt.asic.wallet_hash_prefix, "",
        receipt.protocol_mode, receipt.worker_count, apiCovered, 0,
        receipt.asic.nameplate_hs, receipt.hashrate.proxy_verified_hs, receipt.hashrate.asic_reported_hs, pctV1, "unknown",
        null, null, null, null, null, null, null,
        receipt.shares.submitted_lan, receipt.shares.accepted, receipt.shares.rejected,
        receipt.shares.dropped_stale_local, receipt.shares.dropped_duplicate_local,
        receipt.shares.lost_during_outage, receipt.bandwidth.reduction_pct,
      ));
    stmts.push(db.prepare(`
      INSERT INTO firmware_observations (
        receipt_id, sample_idx, firmware_family, firmware_string,
        advertised_devfee_pct, observed_devfee_pct, ratio, ci_low, ci_high
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .bind(
        receipt.receipt_id, 0, receipt.asic.firmware_family, receipt.asic.firmware_string,
        null, null,
        isMixedV1 ? null : (receipt.hidden_fee?.ratio ?? null),
        isMixedV1 ? null : (receipt.hidden_fee?.ci_low ?? null),
        isMixedV1 ? null : (receipt.hidden_fee?.ci_high ?? null),
      ));
  }

  await db.batch(stmts);
  return true;
}

export async function getReceipt(db: Database, id: string): Promise<Receipt | null> {
  const row = await db.prepare("SELECT raw_json FROM asic_receipts WHERE receipt_id = ?")
    .bind(id).first<{ raw_json: string }>();
  return row ? JSON.parse(row.raw_json) : null;
}

export interface Sample {
  receipt_id: string;
  sample_idx: number;
  schema_version: string;
  coin: Coin;
  captured_at: number;
  started_at: number | null;
  route_id: string;
  active_mining_sec: number;
  pool_slug: string;
  wan_latency_tier: Tier;
  wan_p50_ms: number | null;
  wan_p95_ms: number | null;
  model: string;
  vendor: Asic["vendor"];
  wallet_hash_prefix: string;
  proxy_hash_prefix: string;
  protocol_mode: Mode;
  worker_count: number;
  asic_api_covered_workers: number;
  steady_state: number;
  nameplate_hs: number | null;
  proxy_verified_hs: number;
  asic_reported_hs: number | null;
  pct_of_nameplate: number | null;
  tuning_bucket: TuningBucket;
  interval_sec: number | null;
  delta_shares_submitted_lan: number | null;
  delta_shares_accepted: number | null;
  delta_shares_rejected: number | null;
  delta_shares_saved: number | null;
  delta_bytes_in: number | null;
  delta_bytes_out: number | null;
  submitted_lan: number;
  accepted: number;
  rejected: number;
  dropped_stale_local: number;
  dropped_duplicate_local: number;
  lost_during_outage: number;
  reduction_pct: number;
  firmware_family: Firmware["firmware_family"];
  firmware_string: string;
  advertised_devfee_pct: number | null;
  observed_devfee_pct: number | null;
  ratio: number | null;
  ci_low: number | null;
  ci_high: number | null;
  is_mixed_v1: number;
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
  for (const [column, value] of Object.entries({ coin, firmware_family: family })) {
    if (value !== null) {
      where.push(column + " = ?");
      args.push(value);
    }
  }
  if (model !== null) {
    const names = modelAliases(normalizeModel(model));
    where.push(`LOWER(model) IN (${names.map(() => "LOWER(?)").join(", ")})`);
    args.push(...names);
  }
  return rows<Sample>(db.prepare(`
    SELECT receipt_id, sample_idx, schema_version, coin, captured_at,
           started_at, route_id,
           active_mining_sec, pool_slug, wan_latency_tier, wan_p50_ms,
           wan_p95_ms, model, vendor, wallet_hash_prefix, proxy_hash_prefix,
           protocol_mode, worker_count, asic_api_covered_workers, steady_state,
           nameplate_hs, proxy_verified_hs, asic_reported_hs, pct_of_nameplate,
           tuning_bucket, interval_sec, delta_shares_submitted_lan, delta_shares_accepted,
           delta_shares_rejected, delta_shares_saved, delta_bytes_in, delta_bytes_out,
           submitted_lan, accepted, rejected, dropped_stale_local,
           dropped_duplicate_local, lost_during_outage, reduction_pct,
           firmware_family, firmware_string, advertised_devfee_pct, observed_devfee_pct,
           ratio, ci_low, ci_high, is_mixed_v1
    FROM receipts WHERE ${where.join(" AND ")} ORDER BY captured_at, receipt_id, sample_idx`).bind(...args));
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
