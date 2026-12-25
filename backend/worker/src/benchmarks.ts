import { metadata, type Asic, type Coin, type Mode } from "./catalog.ts";
import type { Sample } from "./db.ts";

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
const nameplate = (s: Sample) => s.nameplate_hs ? s.proxy_verified_hs / s.nameplate_hs * 100 : null;
const feePct = (ratio: number | null) => ratio && ratio > 0 ? (1 - 1 / ratio) * 100 : null;

function hours(samples: Sample[]) {
  return Math.round(samples.reduce((total, s) => total + s.active_mining_sec, 0) / 360) / 10;
}

function rigs(samples: Sample[]) {
  return new Set(samples.map(s => s.wallet_hash_prefix).filter(Boolean)).size;
}

function lastSeen(samples: Sample[]) {
  return samples.length ? samples.reduce((latest, s) => Math.max(latest, s.captured_at), 0) : null;
}

function modes(samples: Sample[]) {
  const counts = { "sv1->sv2": 0, "sv1->sv1": 0, "zip301->zip301": 0 };
  for (const sample of samples) counts[sample.protocol_mode]++;
  return counts;
}

function status(baseline: Asic | undefined, samples: number, distinctRigs: number) {
  if (baseline?.source === "nrg_lab") return "verified";
  return samples >= 5 && distinctRigs >= 3 ? "community" : "estimated";
}

export function summary(samples: Sample[]) {
  const byCoin = (coin: Coin) => {
    const group = samples.filter(s => s.coin === coin);
    return { receipts: group.length, median_hs: median(group, s => s.proxy_verified_hs) };
  };
  const tiers = { lan: 0, good: 0, fair: 0, high: 0, extreme: 0, unknown: 0 };
  for (const sample of samples) tiers[sample.wan_latency_tier]++;
  return {
    receipts: samples.length,
    distinct_rigs: rigs(samples),
    audited_hours: hours(samples),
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
  return JSON.stringify([s.coin, s.model, s.firmware_family, s.firmware_string]);
}

function modelKey(s: Asic | Sample) {
  return JSON.stringify([s.coin, s.model]);
}

function asicRow(asic: Asic, samples: Sample[]) {
  const { model, vendor, coin, source, hashrate_hs, power_w, j_per_th, j_per_ksol, note } = asic;
  const algorithm = metadata.algorithms.find(a => a.coin === coin)!;
  const distinct = rigs(samples);
  const rates = sorted(samples, s => s.proxy_verified_hs);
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
      distinct_rigs: distinct,
      audited_hours: hours(samples),
      median_hs: quantile(rates, 0.5),
      p25_hs: quantile(rates, 0.25),
      p75_hs: quantile(rates, 0.75),
      median_pct_of_nameplate: medianPct(samples, nameplate),
      median_reject_pct: medianPct(samples, reject),
      median_saved_pct: medianPct(samples, saved),
    } : null,
    median_bandwidth_reduction_pct: medianPct(samples, bandwidth),
    stock_protocol_quirks: JSON.parse(asic.stock_protocol_quirks),
    sv1_to_sv2_compat: compatibility(asic, samples),
    top_firmware: topFirmware,
    protocol_modes: modes(samples),
  };
}

export function asics(catalog: Asic[], samples: Sample[], params: URLSearchParams) {
  const groups = groupBy(samples, modelKey);
  const coin = params.get("coin");
  const vendor = params.get("vendor");
  const status = params.get("status");
  return catalog
    .filter(a => (!coin || a.coin === coin) && (!vendor || a.vendor === vendor))
    .map(a => asicRow(a, groups.get(modelKey(a)) ?? []))
    .filter(a => !status || a.verification_status === status);
}

export function firmware(catalog: Asic[], samples: Sample[]) {
  const baselines = new Map(catalog.map(asic => [modelKey(asic), asic]));
  return Array.from(groupBy(samples, firmwareKey).values(), group => {
    const { firmware_family, firmware_string, model, coin } = group[0];
    const distinct = rigs(group);
    const intervals = group.filter(s => s.ci_low && s.ci_high);
    const low = medianPct(intervals, s => feePct(s.ci_low));
    const high = medianPct(intervals, s => feePct(s.ci_high));
    return {
      firmware_family, firmware_string, model, coin,
      samples: group.length,
      distinct_rigs: distinct,
      median_pct_of_nameplate: medianPct(group, nameplate),
      median_reject_pct: medianPct(group, reject),
      median_hidden_fee_pct: medianPct(group, s => feePct(s.ratio)),
      hidden_fee_ci: low === null || high === null ? null : { low, high },
      sv2_translation_share_pct: roundPct(modes(group)["sv1->sv2"] / group.length * 100),
      verification_status: status(baselines.get(modelKey(group[0])), group.length, distinct),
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
      receipts: group.length,
      wan_p50_ms: median(group, s => s.wan_p50_ms),
      wan_p95_ms: median(group, s => s.wan_p95_ms),
      median_saved_share_pct: medianPct(group, saved),
      median_outage_loss_pct: medianPct(group, lost),
      bandwidth_reduction_pct_by_mode: Object.fromEntries(metadata.protocol_modes.map(m => [m, byMode(m)])),
    };
  });
}
