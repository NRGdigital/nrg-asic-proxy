import { classifyTuning, lookupNameplateHs, metadata, normalizeModel, type Asic, type Coin, type Mode, type TuningBucket, type TuningFilter } from "./catalog.ts";
import type { Sample } from "./db.ts";
import { hasMatchedCoverage } from "./validate.ts";

type Measure = (sample: Sample) => number | null;

function groupBy(samples: Sample[], keyOf: (row: Sample) => string) {
  const groups = new Map<string, Sample[]>();
  for (const sample of samples) {
    const key = keyOf(sample);
    const group = groups.get(key);
    if (group) group.push(sample);
    else groups.set(key, [sample]);
  }
  return groups;
}

function sorted(samples: Sample[], measure: Measure) {
  return samples.map(measure).filter((n): n is number => n !== null && Number.isFinite(n))
    .sort((a, b) => a - b);
}

// Interpolate between adjacent ranks. At p=0.5 this averages the middle pair.
function quantile(values: number[], p: number) {
  if (!values.length) return null;
  const rank = (values.length - 1) * p;
  const lower = Math.floor(rank);
  return values[lower] + (values[Math.ceil(rank)] - values[lower]) * (rank - lower);
}

function median(samples: Sample[], measure: Measure) {
  return quantile(sorted(samples, measure), 0.5);
}

function roundPct(value: number) {
  return Math.round(value * 100) / 100;
}

function medianPct(samples: Sample[], measure: Measure) {
  const value = median(samples, measure);
  return value === null ? null : roundPct(value);
}

const bandwidth = (s: Sample) => s.reduction_pct;
const saved = (s: Sample) => (s.dropped_stale_local + s.dropped_duplicate_local) / Math.max(1, s.submitted_lan) * 100;
const lost = (s: Sample) => s.lost_during_outage / Math.max(1, s.submitted_lan) * 100;
const reject = (s: Sample) => s.rejected / Math.max(1, s.accepted + s.rejected) * 100;
const feePct = (ratio: number | null) => ratio && ratio > 0 ? (1 - 1 / ratio) * 100 : null;
const perUnitHs = (s: Sample) => (s.worker_count > 1 ? s.proxy_verified_hs / s.worker_count : s.proxy_verified_hs);
const isGatedV2DevFee = (s: Sample) =>
  s.schema_version === "nrgasic.audit.v2"
  && Boolean(s.steady_state)
  && hasMatchedCoverage(s.worker_count, s.asic_api_covered_workers);

function evaluateSampleTuning(s: Sample, baselines: Map<string, Asic>): { pctOfNameplate: number | null; tuningBucket: TuningBucket } {
  const canon = normalizeModel(s.model);
  if (s.schema_version === "nrgasic.audit.v2") {
    const np = lookupNameplateHs(s.coin, canon, baselines);
    return classifyTuning({
      proxyVerifiedHs: s.proxy_verified_hs,
      workerCount: s.worker_count,
      nameplateHs: np,
      steadyState: Boolean(s.steady_state),
    });
  }
  const np = s.nameplate_hs ?? lookupNameplateHs(s.coin, canon, baselines);
  if (s.is_mixed_v1 || !np || np <= 0 || s.worker_count <= 0 || s.proxy_verified_hs <= 0) {
    return { pctOfNameplate: null, tuningBucket: "unknown" };
  }
  return {
    pctOfNameplate: roundPct((perUnitHs(s) / np) * 100),
    tuningBucket: "unknown",
  };
}

function tuningBreakdown(samples: Sample[], baselines: Map<string, Asic>) {
  const counts = { nominal: 0, underclock: 0, overclock: 0, unknown: 0 };
  for (const s of samples) {
    counts[evaluateSampleTuning(s, baselines).tuningBucket]++;
  }
  return counts;
}

function baselineMap(catalog: Asic[]) {
  return new Map(catalog.map(asic => [`${asic.coin}:${normalizeModel(asic.model)}`, asic]));
}

function receiptCount(samples: Sample[]) {
  return new Set(samples.map(s => s.receipt_id)).size;
}

function hours(samples: Sample[], dedupeByReceipt = false) {
  const v2Intervals = new Map<string, number>();
  const v1Sessions = new Map<string, number>();
  for (const s of samples) {
    if (s.schema_version === "nrgasic.audit.v2" && typeof s.interval_sec === "number" && s.interval_sec > 0) {
      const k = dedupeByReceipt ? s.receipt_id : JSON.stringify([s.receipt_id, normalizeModel(s.model)]);
      const prev = v2Intervals.get(k) ?? 0;
      if (s.interval_sec > prev) v2Intervals.set(k, s.interval_sec);
      continue;
    }
    const rigTag = s.proxy_hash_prefix?.trim() || s.wallet_hash_prefix?.trim() || normalizeModel(s.model) || "unknown";
    const anchor = s.started_at && Number.isFinite(s.started_at) ? s.started_at : s.captured_at;
    const sessionKey = JSON.stringify([rigTag, s.coin, s.route_id ?? "", anchor]);
    const prev = v1Sessions.get(sessionKey) ?? 0;
    if (s.active_mining_sec > prev) v1Sessions.set(sessionKey, s.active_mining_sec);
  }
  let totalSec = 0;
  for (const sec of v2Intervals.values()) totalSec += sec;
  for (const sec of v1Sessions.values()) totalSec += sec;
  return Math.round(totalSec / 360) / 10;
}

function rigKeyMap(samples: Sample[]) {
  const modelsWithFingerprint = new Set<string>();
  const legacyModels = new Set<string>();
  let hasLegacyUnknown = false;
  const maxWorkers = new Map<string, number>();

  // Only an unambiguous v2 proxy can absorb a legacy wallet identity.
  const walletProxies = new Map<string, Set<string>>();
  for (const s of samples) {
    const proxy = s.proxy_hash_prefix?.trim();
    const wallet = s.wallet_hash_prefix?.trim();
    if (s.schema_version !== "nrgasic.audit.v2" || !proxy || !wallet) continue;
    const key = `${wallet}:${s.coin}:${normalizeModel(s.model)}`;
    const proxies = walletProxies.get(key) ?? new Set<string>();
    proxies.add(proxy);
    walletProxies.set(key, proxies);
  }

  const bump = (key: string, wc: number) => {
    const safeWc = Number.isFinite(wc) && wc >= 0 ? wc : 0;
    const prev = maxWorkers.get(key);
    if (prev === undefined || safeWc > prev) maxWorkers.set(key, safeWc);
  };

  for (const s of samples) {
    const proxy = s.proxy_hash_prefix?.trim() ?? "";
    const wallet = s.wallet_hash_prefix?.trim() ?? "";
    const model = normalizeModel(s.model);
    const mk = `${s.coin}:${model}`;
    if (proxy) {
      bump(`p:${proxy}:${mk}`, s.worker_count);
      modelsWithFingerprint.add(mk);
    } else if (wallet) {
      const proxies = walletProxies.get(`${wallet}:${mk}`);
      // Let v2 rows supply the accurate per-model count for collapsed rigs.
      if (s.schema_version !== "nrgasic.audit.v1" || proxies?.size !== 1) {
        bump(`w:${wallet}:${mk}`, s.worker_count);
      }
      modelsWithFingerprint.add(mk);
    } else if (model.toLowerCase() === "unknown" || model === "") {
      hasLegacyUnknown = true;
    } else {
      legacyModels.add(mk);
    }
  }
  for (const mk of legacyModels) {
    if (!modelsWithFingerprint.has(mk)) {
      let maxLegacy = 0;
      let hasAny = false;
      for (const s of samples) {
        if (!s.proxy_hash_prefix?.trim() && !s.wallet_hash_prefix?.trim() && `${s.coin}:${normalizeModel(s.model)}` === mk) {
          if (Number.isFinite(s.worker_count) && s.worker_count >= 0) {
            if (!hasAny || s.worker_count > maxLegacy) maxLegacy = s.worker_count;
            hasAny = true;
          }
        }
      }
      bump(`legacy:${mk}`, hasAny ? maxLegacy : 1);
    }
  }
  if (maxWorkers.size === 0 && hasLegacyUnknown) {
    let maxUnk = 0;
    let hasAny = false;
    for (const s of samples) {
      if (Number.isFinite(s.worker_count) && s.worker_count >= 0) {
        if (!hasAny || s.worker_count > maxUnk) maxUnk = s.worker_count;
        hasAny = true;
      }
    }
    bump("legacy:unknown", hasAny ? maxUnk : 1);
  }
  return maxWorkers;
}

function rigs(samples: Sample[]) {
  return rigKeyMap(samples).size;
}

function totalWorkersObserved(samples: Sample[]) {
  let total = 0;
  for (const wc of rigKeyMap(samples).values()) total += wc;
  return total;
}

function lastSeen(samples: Sample[]) {
  return samples.length ? samples.reduce((latest, s) => Math.max(latest, s.captured_at), 0) : null;
}

function modes(samples: Sample[]) {
  const counts = { "sv1->sv2": 0, "sv1->sv1": 0, "zip301->zip301": 0 };
  const seen = new Set<string>();
  for (const sample of samples) {
    if (seen.has(sample.receipt_id)) continue;
    seen.add(sample.receipt_id);
    counts[sample.protocol_mode]++;
  }
  return counts;
}

function status(baseline: Asic | undefined, samples: number, distinctRigs: number) {
  if (baseline?.source === "nrg_lab") return "verified";
  return samples >= 5 && distinctRigs >= 3 ? "community" : "estimated";
}

export function summary(samples: Sample[]) {
  const byCoin = (coin: Coin) => {
    const group = samples.filter(s => s.coin === coin);
    return { receipts: receiptCount(group), median_hs: median(group, perUnitHs) };
  };
  const tiers = { lan: 0, good: 0, fair: 0, high: 0, extreme: 0, unknown: 0 };
  const seenReceipts = new Set<string>();
  for (const sample of samples) {
    if (seenReceipts.has(sample.receipt_id)) continue;
    seenReceipts.add(sample.receipt_id);
    tiers[sample.wan_latency_tier]++;
  }
  return {
    receipts: seenReceipts.size,
    distinct_rigs: rigs(samples),
    total_workers_observed: totalWorkersObserved(samples),
    audited_hours: hours(samples, true),
    by_coin: { BTC: byCoin("BTC"), ZEC: byCoin("ZEC") },
    by_protocol_mode: modes(samples),
    median_bandwidth_reduction_pct: medianPct(samples, bandwidth),
    median_saved_share_pct: medianPct(samples, saved),
    median_outage_loss_pct: medianPct(samples, lost),
    latency_tiers: tiers,
    last_captured_at: lastSeen(samples),
  };
}

function compatibility(asic: Asic, samples: Sample[]) {
  const translated = asic.coin === "ZEC" ? [] : samples.filter(s => s.protocol_mode === "sv1->sv2");
  let status = "untested";
  if (asic.coin === "ZEC") status = "not_applicable";
  else if (translated.length) status = asic.source === "nrg_lab" ? "verified" : "community";
  return { status, receipts: translated.length, last_seen_at: lastSeen(translated) };
}

function firmwareKey(s: Sample) {
  return JSON.stringify([s.coin, normalizeModel(s.model), s.firmware_family, s.firmware_string]);
}

function modelKey(s: Asic | Sample) {
  return JSON.stringify([s.coin, normalizeModel(s.model)]);
}

function asicRow(asic: Asic, samples: Sample[], baselines: Map<string, Asic>) {
  const { model, vendor, coin, source, hashrate_hs, power_w, j_per_th, j_per_ksol, note } = asic;
  const algorithm = metadata.algorithms.find(a => a.coin === coin)!;
  const distinct = rigs(samples);
  const steadyV2 = samples.filter(s => s.schema_version === "nrgasic.audit.v2" && Boolean(s.steady_state));
  const rates = sorted(steadyV2, perUnitHs);
  const pctValues = steadyV2
    .map(s => evaluateSampleTuning(s, baselines).pctOfNameplate)
    .filter((v): v is number => v !== null && Number.isFinite(v))
    .sort((a, b) => a - b);
  const topFirmware = Array.from(groupBy(samples, firmwareKey).values(), group => ({
    firmware_family: group[0].firmware_family,
    firmware_string: group[0].firmware_string,
    samples: group.length,
  })).sort((a, b) => b.samples - a.samples);
  return {
    model, vendor, coin,
    algorithm: algorithm.id,
    hashrate_unit: algorithm.unit,
    verification_status: status(asic, samples.length, distinct),
    baseline: { source, hashrate_hs, power_w, j_per_th, j_per_ksol, ...(note && { note }) },
    live: samples.length ? {
      samples: samples.length,
      steady_state_samples: steadyV2.length,
      distinct_rigs: distinct,
      total_workers_observed: totalWorkersObserved(samples),
      audited_hours: hours(samples),
      median_hs: quantile(rates, 0.5),
      p25_hs: quantile(rates, 0.25),
      p75_hs: quantile(rates, 0.75),
      median_pct_of_nameplate: pctValues.length ? roundPct(quantile(pctValues, 0.5)!) : null,
      median_reject_pct: medianPct(samples, reject),
      median_saved_pct: medianPct(samples, saved),
      tuning_breakdown: tuningBreakdown(samples, baselines),
    } : null,
    median_bandwidth_reduction_pct: medianPct(samples, bandwidth),
    stock_protocol_quirks: JSON.parse(asic.stock_protocol_quirks),
    sv1_to_sv2_compat: compatibility(asic, samples),
    top_firmware: topFirmware,
    protocol_modes: modes(samples),
  };
}

export function asics(catalog: Asic[], samples: Sample[], params: URLSearchParams) {
  const baselines = baselineMap(catalog);
  const tuning = (params.get("tuning") ?? "all") as TuningFilter;
  const scoped = tuning !== "all"
    ? samples.filter(s => evaluateSampleTuning(s, baselines).tuningBucket === tuning)
    : samples;
  const groups = groupBy(scoped, modelKey);
  const coin = params.get("coin");
  const vendor = params.get("vendor");
  const statusFilter = params.get("status");
  return catalog
    .filter(a => (!coin || a.coin === coin) && (!vendor || a.vendor === vendor))
    .map(a => asicRow(a, groups.get(modelKey(a)) ?? [], baselines))
    .filter(a => (!statusFilter || a.verification_status === statusFilter) && (tuning === "all" || a.live !== null));
}

export function firmware(catalog: Asic[], samples: Sample[], tuning: TuningFilter = "all") {
  const baselines = baselineMap(catalog);
  const scoped = tuning !== "all"
    ? samples.filter(s => evaluateSampleTuning(s, baselines).tuningBucket === tuning)
    : samples;
  return Array.from(groupBy(scoped, firmwareKey).values(), group => {
    const { firmware_family, firmware_string, model, coin } = group[0];
    const distinct = rigs(group);
    const gatedV2 = group.filter(s => isGatedV2DevFee(s) && s.observed_devfee_pct !== null);
    const intervals = group.filter(s => (s.schema_version !== "nrgasic.audit.v2" || isGatedV2DevFee(s)) && s.ci_low && s.ci_high);
    const low = medianPct(intervals, s => feePct(s.ci_low));
    const high = medianPct(intervals, s => feePct(s.ci_high));
    const pctSamples = group
      .map(s => evaluateSampleTuning(s, baselines).pctOfNameplate)
      .filter((v): v is number => v !== null && Number.isFinite(v))
      .sort((a, b) => a - b);
    const hiddenFeePct = gatedV2.length
      ? medianPct(gatedV2, s => s.observed_devfee_pct)
      : medianPct(group.filter(s => s.schema_version !== "nrgasic.audit.v2"), s => feePct(s.ratio));
    return {
      firmware_family, firmware_string, model: normalizeModel(model), coin,
      samples: group.length,
      steady_state_samples: group.filter(s => s.schema_version === "nrgasic.audit.v2" && Boolean(s.steady_state)).length,
      distinct_rigs: distinct,
      total_workers_observed: totalWorkersObserved(group),
      median_pct_of_nameplate: pctSamples.length ? roundPct(quantile(pctSamples, 0.5)!) : null,
      median_reject_pct: medianPct(group, reject),
      median_advertised_devfee_pct: medianPct(group, s => s.advertised_devfee_pct),
      median_observed_devfee_pct: medianPct(gatedV2, s => s.observed_devfee_pct),
      median_hidden_fee_pct: hiddenFeePct,
      hidden_fee_ci: low === null || high === null ? null : { low, high },
      sv2_translation_share_pct: roundPct(modes(group)["sv1->sv2"] / receiptCount(group) * 100),
      verification_status: status(baselines.get(modelKey(group[0])), group.length, distinct),
      tuning_breakdown: tuningBreakdown(group, baselines),
    };
  });
}

export function latency(samples: Sample[]) {
  const groups = groupBy(samples, s => JSON.stringify([s.pool_slug, s.coin, s.wan_latency_tier]));
  return Array.from(groups.values(), group => {
    const { pool_slug, coin, wan_latency_tier } = group[0];
    const byMode = (mode: Mode) => medianPct(group.filter(s => s.protocol_mode === mode), bandwidth);
    return {
      pool_slug, coin, latency_tier: wan_latency_tier,
      receipts: receiptCount(group),
      wan_p50_ms: median(group, s => s.wan_p50_ms),
      wan_p95_ms: median(group, s => s.wan_p95_ms),
      median_saved_share_pct: medianPct(group, saved),
      median_outage_loss_pct: medianPct(group, lost),
      bandwidth_reduction_pct_by_mode: Object.fromEntries(metadata.protocol_modes.map(m => [m, byMode(m)])),
    };
  });
}
