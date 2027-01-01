import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { test, type TestContext } from "node:test";
import { receiptSHA256 } from "./canonical.ts";
import { FakeD1 } from "./fake-d1.test-support.ts";
import worker from "./index.ts";
import { classifyTuning } from "./catalog.ts";

function sample(name: string) {
  return JSON.parse(readFileSync(new URL(`../../../docs/api-samples/${name}.json`, import.meta.url), "utf8"));
}

const now = sample("receipt").captured_at;
const cutoff = now - 30 * 86400;

function fixture(t: TestContext) {
  t.mock.method(Date, "now", () => now * 1000);
  const DB = new FakeD1();
  t.after(() => DB.close());
  let sequence = 0;

  async function submit(receipt = sample("receipt")) {
    receipt.receipt_id = (++sequence).toString(16).padStart(32, "0");
    receipt.receipt_sha256 = await receiptSHA256(receipt);
    const response = await worker.fetch(new Request("http://localhost/v1/audits", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(receipt),
    }), { DB });
    assert.equal(response.status, 201, await response.text());
  }

  async function get(path: string) {
    const response = await worker.fetch(new Request(`http://localhost/v1/benchmarks/${path}`), { DB });
    assert.equal(response.status, 200, path);
    assert.equal(response.headers.get("Content-Type"), "application/json; charset=utf-8");
    assert.equal(response.headers.get("Cache-Control"), "public, max-age=0, s-maxage=60, stale-while-revalidate=300");
    const { data, ...envelope } = JSON.parse(await response.text());
    const expected = sample(path.split("?")[0]);
    delete expected.meta.illustrative;
    assert.deepEqual(envelope, { schema: expected.schema, generated_at: now, meta: expected.meta });
    return data;
  }

  return { DB, submit, get };
}

test("empty matrices retain full ASIC catalog baselines, stock quirks and eight firmware families", async (t) => {
  const { get } = fixture(t);
  const asics = await get("asics");
  assert.equal(asics.rows.length, 26);
  assert.equal(asics.rows.filter((r: { coin: string }) => r.coin === "BTC").length, 20);
  assert.equal(asics.rows.filter((r: { coin: string }) => r.coin === "ZEC").length, 6);
  for (const row of asics.rows) {
    assert.equal(row.verification_status, "estimated");
    assert.equal(row.baseline.source, "nameplate");
  }
  const byModel = new Map(asics.rows.map((r: { model: string }) => [r.model, r]));
  for (const expected of sample("asics").data.rows) {
    assert.deepEqual(byModel.get(expected.model), expected);
  }
  for (const model of [
    "Antminer S23 XP Hyd", "Antminer U3S23H", "Antminer S21 XP", "Antminer S21 Pro",
    "Antminer S21", "Antminer S19 XP", "Antminer S19k Pro",
    "Whatsminer M79S", "Whatsminer M70S+", "Whatsminer M66S", "Whatsminer M63S+",
    "Whatsminer M60S+", "Whatsminer M50S",
    "Canaan Avalon A16 XP", "Canaan Avalon A15", "Canaan Avalon A1566HA",
    "Bitaxe Gamma", "NerdQAxe++",
    "Antminer Z15K", "Antminer Z15", "Antminer Z11", "Innosilicon A9++", "Goldshell Z1 Max",
  ]) {
    assert.ok(byModel.has(model), `missing seeded model ${model}`);
  }
  const z1Max = byModel.get("Goldshell Z1 Max") as { baseline: { note?: string } };
  assert.match(z1Max.baseline.note ?? "", /upcoming|unverified/i);
  const firmware = await get("firmware");
  assert.deepEqual(new Set(firmware.firmware_catalog), new Set(sample("firmware").data.firmware_catalog));
  assert.deepEqual(firmware.rows, []);
  assert.deepEqual(await get("latency"), { rows: [] });
  assert.deepEqual(await get("summary"), {
    receipts: 0, distinct_rigs: 0, total_workers_observed: 0, audited_hours: 0,
    by_coin: { BTC: { receipts: 0, median_hs: null }, ZEC: { receipts: 0, median_hs: null } },
    by_protocol_mode: { "sv1->sv2": 0, "sv1->sv1": 0, "zip301->zip301": 0 },
    median_bandwidth_reduction_pct: null, median_saved_share_pct: null, median_outage_loss_pct: null,
    latency_tiers: { lan: 0, good: 0, fair: 0, high: 0, extreme: 0, unknown: 0 },
    last_captured_at: null,
  });
});

test("summary and latency follow the Go receipts, including coin filters and per-mode medians", async (t) => {
  const { get, submit } = fixture(t);
  await submit();
  await submit(sample("receipt_zec"));
  // The illustrative responses use 2.72 for ZEC. The signed receipt contains 2.64.
  const summary = await get("summary");
  const { median_bandwidth_reduction_pct, ...rest } = summary;
  assert.ok(Math.abs(median_bandwidth_reduction_pct - 33.105) < 0.00501);
  assert.deepEqual({ ...rest, median_bandwidth_reduction_pct: 33.14 }, sample("summary").data);
  const btc = await get("summary?coin=BTC");
  assert.equal(btc.receipts, 1);
  assert.equal(btc.by_coin.ZEC.receipts, 0);
  assert.equal(btc.median_bandwidth_reduction_pct, 63.57);

  const expected = sample("latency").data.rows;
  expected[1].bandwidth_reduction_pct_by_mode["zip301->zip301"] = 2.64;
  assert.deepEqual(new Set((await get("latency")).rows), new Set(expected));
  assert.deepEqual(await get("latency?coin=ZEC"), { rows: [expected[1]] });
});

test("ASIC vendor and coin filters retain ZEC catalog quirks and mark SV2 inapplicable", async (t) => {
  const { get, submit } = fixture(t);
  const zec = sample("receipt_zec");
  await submit();
  await submit(zec);
  const expected = {
    ...sample("asics").data.rows[2],
    live: {
      samples: 1, steady_state_samples: 0, distinct_rigs: 1, total_workers_observed: 1, audited_hours: 1,
      median_hs: null, p25_hs: null, p75_hs: null,
      median_pct_of_nameplate: null, median_reject_pct: 0.44, median_saved_pct: 2.02,
      tuning_breakdown: { nominal: 0, underclock: 0, overclock: 0, unknown: 1 },
    },
    median_bandwidth_reduction_pct: 2.64,
    top_firmware: [{ firmware_family: "bitmain_stock", firmware_string: zec.asic.firmware_string, samples: 1 }],
    protocol_modes: { "sv1->sv2": 0, "sv1->sv1": 0, "zip301->zip301": 1 },
  };
  const byBitmain = await get("asics?vendor=bitmain");
  assert.equal(byBitmain.rows.length, 11);
  assert.deepEqual(byBitmain.rows.find((r: { model: string }) => r.model === "Antminer Z15 Pro"), expected);
  const byZEC = await get("asics?coin=ZEC");
  assert.equal(byZEC.rows.length, 6);
  assert.deepEqual(byZEC.rows.find((r: { model: string }) => r.model === "Antminer Z15 Pro"), expected);
  const btcBitmain = await get("asics?coin=BTC&vendor=bitmain");
  assert.equal(btcBitmain.rows.length, 7);
  assert.ok(btcBitmain.rows.every((r: { coin: string; vendor: string }) => r.coin === "BTC" && r.vendor === "bitmain"));
});

test("firmware filters isolate live observations and preserve null hidden fees", async (t) => {
  const { get, submit } = fixture(t);
  await submit();
  await submit(sample("receipt_zec"));
  const expected = sample("firmware").data;
  const btc = await get("firmware?coin=BTC");
  assert.deepEqual(new Set(btc.firmware_catalog), new Set(expected.firmware_catalog));
  assert.deepEqual(btc.rows, expected.rows);
  const model = encodeURIComponent(expected.rows[0].model);
  assert.deepEqual((await get(`firmware?model=${model}`)).rows, expected.rows);
  assert.deepEqual((await get(`firmware?model=${model}&family=bitmain_stock`)).rows, []);
  const { rows } = await get("firmware?family=bitmain_stock");
  assert.equal(rows.length, 1);
  assert.equal(rows[0].coin, "ZEC");
  assert.equal(rows[0].median_hidden_fee_pct, null);
  assert.equal(rows[0].hidden_fee_ci, null);
  assert.equal(rows[0].sv2_translation_share_pct, 0);
});

for (const [rigs, status] of [
  [["a", "b", "c", "a"], "estimated"],
  [["a", "b", "a", "b", ""], "estimated"],
  [["a", "b", "a", "b", "c"], "community"],
] as const) {
  const distinct = new Set(rigs.filter(Boolean)).size;
  test(`${rigs.length} receipts from ${distinct} rigs in the inclusive 30-day window are ${status}`, async (t) => {
    const { get, submit } = fixture(t);
    for (const [i, rig] of ["d", ...rigs].entries()) {
      const receipt = sample("receipt");
      receipt.asic.wallet_hash_prefix = rig.repeat(12);
      receipt.captured_at = cutoff - 1 + i;
      receipt.started_at = receipt.captured_at - receipt.duration_sec;
      await submit(receipt);
    }
    const summary = await get("summary");
    assert.equal(summary.receipts, rigs.length);
    assert.equal(summary.distinct_rigs, distinct);
    assert.equal(summary.last_captured_at, cutoff + rigs.length - 1);
    const asics = await get(`asics?status=${status}`);
    const live = asics.rows.filter((row: { live: unknown }) => row.live);
    assert.equal(live.length, 1);
    assert.equal(live[0].verification_status, status);
    assert.equal(live[0].live.samples, rigs.length);
    assert.equal(live[0].live.distinct_rigs, distinct);
    const firmware = await get("firmware");
    assert.equal(firmware.rows[0].verification_status, status);
    assert.equal(firmware.rows[0].samples, rigs.length);
    assert.equal(firmware.rows[0].distinct_rigs, distinct);
    assert.equal((await get("latency")).rows[0].receipts, rigs.length);
    assert.deepEqual(await get("asics?status=verified"), { rows: [] });
  });
}

test("only an NRG lab baseline qualifies as verified, even with no live observations", async (t) => {
  const { DB, get } = fixture(t);
  const model = sample("receipt").asic.model;
  DB.sqlite.prepare("UPDATE asic_catalog SET source = 'nrg_lab' WHERE model = ?").run(model);
  const { rows } = await get("asics?status=verified");
  assert.equal(rows.length, 1);
  assert.equal(rows[0].model, model);
  assert.equal(rows[0].verification_status, "verified");
  assert.equal(rows[0].baseline.source, "nrg_lab");
  assert.equal(rows[0].live, null);
});

test("medians use per-receipt percentages and SV2 compatibility counts only translated observations", async (t) => {
  const { get, submit } = fixture(t);
  for (const [i, reduction] of [100, 20, -10, 50].entries()) {
    const receipt = sample("receipt");
    receipt.started_at -= 3 - i;
    receipt.captured_at -= 3 - i;
    receipt.bandwidth.reduction_pct = reduction;
    receipt.latency.wan_rtt_ms.p50 = [210, 220, 280, 215][i];
    receipt.latency.wan_rtt_ms.p95 = [341, 400, 330, 280][i];
    receipt.shares.submitted_lan = 2000;
    receipt.shares.lost_during_outage = 10;
    if (i % 2 === 1) receipt.hidden_fee = null;
    else receipt.hidden_fee = { ...receipt.hidden_fee, ratio: i === 0 ? 1 : 2, ci_low: 0.8, ci_high: 2.5 };
    if (i === 3) {
      receipt.protocol_mode = "sv1->sv1";
      receipt.upstream_protocol = receipt.pools[0].protocol = "sv1";
      receipt.upstream_mode = "passthrough";
      receipt.capabilities.sv2_translation = false;
      receipt.latency.sv2_handshake_ms = null;
    }
    await submit(receipt);
  }
  const summary = await get("summary");
  assert.equal(summary.median_bandwidth_reduction_pct, 35);
  assert.equal(summary.median_saved_share_pct, 0.6);
  assert.equal(summary.median_outage_loss_pct, 0.5);
  const asic = (await get("asics")).rows.find((row: { live: unknown }) => row.live);
  assert.equal(asic.median_bandwidth_reduction_pct, 35);
  assert.deepEqual(asic.protocol_modes, { "sv1->sv2": 3, "sv1->sv1": 1, "zip301->zip301": 0 });
  assert.deepEqual(asic.sv1_to_sv2_compat, { status: "community", receipts: 3, last_seen_at: now - 1 });
  const [firmware] = (await get("firmware")).rows;
  // Median of 0% and 50% is 25%. Converting the median ratio instead would give 33.33%.
  assert.equal(firmware.median_hidden_fee_pct, 25);
  assert.deepEqual(firmware.hidden_fee_ci, { low: -25, high: 60 });
  assert.equal(firmware.sv2_translation_share_pct, 75);
  const [latency] = (await get("latency")).rows;
  assert.equal(latency.wan_p50_ms, 217.5);
  assert.equal(latency.wan_p95_ms, 335.5);
  assert.equal(latency.median_saved_share_pct, 0.6);
  assert.equal(latency.median_outage_loss_pct, 0.5);
  assert.deepEqual(latency.bandwidth_reduction_pct_by_mode, { "sv1->sv2": 20, "sv1->sv1": 50, "zip301->zip301": null });
});

test("legacy un-fingerprinted rigs use deterministic fallback, normalize aliases, and dedupe cumulative session hours", async (t) => {
  const { get, submit } = fixture(t);
  const runStart = now - 10800;

  // Un-fingerprinted S19 XP hourly checkpoints from one continuous session (3600 -> 7200 -> 10800s => 3.0h, not 6.0h).
  for (const [i, sec] of [3600, 7200, 10800, 3600, 7200].entries()) {
    const r = sample("receipt");
    r.asic.model = "Antminer S19 XP";
    r.asic.vendor = "bitmain";
    r.asic.firmware_family = "vnish";
    r.asic.firmware_string = "Vnish 1.3.6";
    r.asic.wallet_hash_prefix = "";
    r.asic.nameplate_hs = null;
    r.started_at = i < 3 ? runStart : runStart + 1;
    r.captured_at = r.started_at + sec;
    r.duration_sec = sec;
    r.active_mining_sec = sec;
    await submit(r);
  }

  // Un-fingerprinted Antminer S21 (2 receipts => 1r fallback).
  for (let i = 0; i < 2; i++) {
    const r = sample("receipt");
    r.asic.model = "Antminer S21";
    r.asic.vendor = "bitmain";
    r.asic.firmware_family = "vnish";
    r.asic.firmware_string = "Vnish 1.3.6";
    r.asic.wallet_hash_prefix = "";
    r.started_at = runStart + 10 + i;
    r.captured_at = r.started_at + 3600;
    r.duration_sec = 3600;
    r.active_mining_sec = 3600;
    await submit(r);
  }

  // Fingerprinted + un-fingerprinted Canaan Avalon Nano 3 (same model => still 1r, no double-count).
  for (const prefix of ["6cb76a591e57", ""]) {
    const r = sample("receipt");
    r.asic.model = "Canaan Avalon Nano 3";
    r.asic.wallet_hash_prefix = prefix;
    r.started_at = runStart + (prefix ? 20 : 21);
    r.captured_at = r.started_at + 3600;
    r.duration_sec = 3600;
    r.active_mining_sec = 3600;
    await submit(r);
  }

  // Legacy alias "Avalon Q" normalizes to "Canaan Avalon Q" and shares the same wallet fingerprint.
  const q = sample("receipt");
  q.asic.model = "Avalon Q";
  q.asic.wallet_hash_prefix = "6cb76a591e57";
  q.started_at = runStart + 30;
  q.captured_at = q.started_at + 3600;
  q.duration_sec = 3600;
  q.active_mining_sec = 3600;
  await submit(q);

  const s = await get("summary");
  // Nano 3 + Avalon Q share wallet_hash_prefix 6cb76a591e57 but are distinct models (2),
  // plus un-fingerprinted S19 XP (1) and S21 (1) => 4 distinct rigs globally.
  assert.equal(s.distinct_rigs, 4);
  // Sessions: S19 XP (3h + 2h = 5h) + S21 (2h) + Nano 3 (2h) + Avalon Q (1h) = 10h
  assert.equal(s.audited_hours, 10);

  const { rows } = await get("asics");
  const byModel = new Map(rows.map((r: { model: string }) => [r.model, r]));
  const s19 = byModel.get("Antminer S19 XP") as { live: { samples: number; distinct_rigs: number; audited_hours: number } };
  assert.equal(s19.live.samples, 5);
  assert.equal(s19.live.distinct_rigs, 1);
  assert.equal(s19.live.audited_hours, 5);

  const s21 = byModel.get("Antminer S21") as { live: { samples: number; distinct_rigs: number } };
  assert.equal(s21.live.samples, 2);
  assert.equal(s21.live.distinct_rigs, 1);

  const nano = byModel.get("Canaan Avalon Nano 3") as { live: { samples: number; distinct_rigs: number } };
  assert.equal(nano.live.samples, 2);
  assert.equal(nano.live.distinct_rigs, 1);

  const aq = byModel.get("Canaan Avalon Q") as { live: { samples: number; distinct_rigs: number } };
  assert.equal(aq.live.samples, 1);
  assert.equal(aq.live.distinct_rigs, 1);

  for (const row of rows) {
    if (row.live) {
      assert.ok(row.live.distinct_rigs >= 1, `${row.model} reported 0r with ${row.live.samples} samples`);
    }
  }

  // Alias-aware firmware filter finds legacy "Avalon Q" rows under canonical name.
  const fw = await get(`firmware?model=${encodeURIComponent("Canaan Avalon Q")}`);
  assert.equal(fw.rows.length, 1);
  assert.equal(fw.rows[0].model, "Canaan Avalon Q");
  assert.equal(fw.rows[0].distinct_rigs, 1);
});

test("two distinct models sharing the same wallet_hash_prefix count as 2 distinct rigs globally", async (t) => {
  const { get, submit } = fixture(t);
  for (const [i, model] of ["Canaan Avalon Nano 3", "Canaan Avalon Q"].entries()) {
    const r = sample("receipt");
    r.asic.model = model;
    r.asic.wallet_hash_prefix = "6cb76a591e57";
    r.started_at = now - 7200 + i;
    r.captured_at = r.started_at + 3600;
    r.duration_sec = 3600;
    r.active_mining_sec = 3600;
    await submit(r);
  }
  const s = await get("summary");
  assert.equal(s.distinct_rigs, 2);
  const { rows } = await get("asics");
  const nano = rows.find((r: { model: string }) => r.model === "Canaan Avalon Nano 3");
  const aq = rows.find((r: { model: string }) => r.model === "Canaan Avalon Q");
  assert.equal(nano.live.distinct_rigs, 1);
  assert.equal(aq.live.distinct_rigs, 1);
});

function makeV2Receipt(overrides: Record<string, unknown> = {}) {
  const base = sample("receipt");
  return {
    ...base,
    schema_version: "nrgasic.audit.v2",
    proxy_hash_prefix: "112233445566",
    interval: {
      interval_sec: 3600,
      delta_shares_submitted_lan: 100,
      delta_shares_accepted: 98,
      delta_shares_rejected: 1,
      delta_shares_saved: 1,
      delta_shares_lost_outage: 0,
      delta_lan_in_bytes: 2000,
      delta_lan_out_bytes: 4000,
      delta_wan_in_bytes: 1000,
      delta_wan_out_bytes: 2000,
      bandwidth_reduction_pct: 50,
    },
    models: [
      {
        model: "Antminer S21",
        model_source: "asic_api",
        vendor: "bitmain",
        firmware_family: "vnish",
        firmware_string: "Vnish 1.3.6",
        user_agent: "cgminer/4.11.1",
        worker_count: 1,
        asic_api_covered_workers: 1,
        steady_state: true,
        proxy_verified_hs: 200e12,
        asic_reported_hs: 204e12,
        interval_sec: 3600,
        delta_shares_submitted_lan: 100,
        delta_shares_accepted: 98,
        delta_shares_rejected: 1,
        delta_shares_saved: 1,
        delta_bytes_in: 1000,
        delta_bytes_out: 2000,
        delta_lan_bytes_in: 2000,
        delta_lan_bytes_out: 4000,
        bandwidth_reduction_pct: 50,
        advertised_devfee_pct: 1.8,
        observed_devfee_pct: 1.96,
        hidden_fee_pct: 1.96,
        hidden_fee: {
          asic_reported_hs: 204e12,
          proxy_verified_hs: 200e12,
          ratio: 0.9804,
          ci_low: 0.94,
          ci_high: 1.02,
          verdict: "ok",
        },
      },
    ],
    ...overrides,
  };
}

test("legacy wallet rigs collapse into a unique v2 proxy using its per-model worker count", async (t) => {
  const { submit, get } = fixture(t);
  const legacy = sample("receipt");
  legacy.asic.model = "Antminer S21";
  legacy.worker_count = 5;
  const v2 = makeV2Receipt();
  v2.models[0].worker_count = 3;
  v2.models[0].asic_api_covered_workers = 3;
  await submit(legacy);
  await submit(v2);
  const summary = await get("summary");
  assert.equal(summary.distinct_rigs, 1);
  assert.equal(summary.total_workers_observed, 3);

  // Multiple v2 proxies sharing a wallet are ambiguous; preserve the v1 rig.
  await submit(makeV2Receipt({ proxy_hash_prefix: "abcdef123456" }));
  const ambiguous = await get("summary");
  assert.equal(ambiguous.distinct_rigs, 3);
  assert.equal(ambiguous.total_workers_observed, 9);
});

test("large-fleet 55/57 matched coverage persists DevFee and passes benchmark gating", async (t) => {
  const { submit, get, DB } = fixture(t);
  const v2 = makeV2Receipt();
  v2.models[0].worker_count = 57;
  v2.models[0].asic_api_covered_workers = 55;
  await submit(v2);
  const fw = (await get("firmware?model=Antminer%20S21")).rows[0];
  assert.equal(fw.median_observed_devfee_pct, 1.96);
  const stored = DB.sqlite.prepare("SELECT observed_devfee_pct, ratio, ci_low, ci_high FROM firmware_observations").get();
  assert.deepEqual({ ...stored }, { observed_devfee_pct: 1.96, ratio: 0.9804, ci_low: 0.94, ci_high: 1.02 });
});

test("classifyTuning enforces exact 85% and 110% boundaries and unknown guards", () => {
  const np = 200e12;
  assert.deepEqual(classifyTuning({ proxyVerifiedHs: 169.8e12, workerCount: 1, nameplateHs: np, steadyState: true }), {
    pctOfNameplate: 84.9, tuningBucket: "underclock",
  });
  assert.deepEqual(classifyTuning({ proxyVerifiedHs: 170e12, workerCount: 1, nameplateHs: np, steadyState: true }), {
    pctOfNameplate: 85, tuningBucket: "nominal",
  });
  assert.deepEqual(classifyTuning({ proxyVerifiedHs: 220e12, workerCount: 1, nameplateHs: np, steadyState: true }), {
    pctOfNameplate: 110, tuningBucket: "nominal",
  });
  assert.deepEqual(classifyTuning({ proxyVerifiedHs: 220.2e12, workerCount: 1, nameplateHs: np, steadyState: true }), {
    pctOfNameplate: 110.1, tuningBucket: "overclock",
  });
  assert.deepEqual(classifyTuning({ proxyVerifiedHs: 200e12, workerCount: 1, nameplateHs: np, steadyState: false }), {
    pctOfNameplate: null, tuningBucket: "unknown",
  });
  assert.deepEqual(classifyTuning({ proxyVerifiedHs: 200e12, workerCount: 0, nameplateHs: np, steadyState: true }), {
    pctOfNameplate: null, tuningBucket: "unknown",
  });
  assert.deepEqual(classifyTuning({ proxyVerifiedHs: 200e12, workerCount: 1, nameplateHs: np, steadyState: true, isLegacyMixedV1: true }), {
    pctOfNameplate: null, tuningBucket: "unknown",
  });
});

test("v2 multi-model receipts support tuning filters, p: rig priority, total_workers_observed, and DevFee gating", async (t) => {
  const { DB, get, submit } = fixture(t);
  const baseModel = makeV2Receipt().models[0];

  // Mixed-fleet v2 receipt: 3x Nano 3 (underclock @ 80%), 1x Avalon Q (nominal @ 100%), 1x S21 (overclock @ 115%).
  const r1 = makeV2Receipt({
    proxy_hash_prefix: "aaaa11112222",
    worker_count: 5,
    models: [
      {
        ...baseModel,
        model: "Canaan Avalon Nano 3",
        vendor: "canaan",
        firmware_family: "avalon_stock",
        firmware_string: "nano3-25103101",
        worker_count: 3,
        asic_api_covered_workers: 3,
        proxy_verified_hs: 9.6e12, // 3.2 TH/s per worker = 80% of 4 TH/s (underclock)
        asic_reported_hs: 9.6e12,
        advertised_devfee_pct: 0,
        observed_devfee_pct: 0,
        hidden_fee_pct: 0,
        hidden_fee: { asic_reported_hs: 9.6e12, proxy_verified_hs: 9.6e12, ratio: 1, ci_low: 0.9, ci_high: 1.1, verdict: "ok" },
      },
      {
        ...baseModel,
        model: "Avalon Q",
        vendor: "canaan",
        firmware_family: "avalon_stock",
        firmware_string: "4.11.1",
        worker_count: 1,
        asic_api_covered_workers: 1,
        proxy_verified_hs: 90e12, // 100% nominal
        asic_reported_hs: 90e12,
        advertised_devfee_pct: 0,
        observed_devfee_pct: 0,
        hidden_fee_pct: 0,
        hidden_fee: { asic_reported_hs: 90e12, proxy_verified_hs: 90e12, ratio: 1, ci_low: 0.9, ci_high: 1.1, verdict: "ok" },
      },
      {
        ...baseModel,
        model: "Antminer S21",
        worker_count: 1,
        asic_api_covered_workers: 1,
        proxy_verified_hs: 230e12, // 115% overclock
        asic_reported_hs: 234.2e12,
        advertised_devfee_pct: 1.8,
        observed_devfee_pct: 1.79,
        hidden_fee_pct: 1.79,
        hidden_fee: { asic_reported_hs: 234.2e12, proxy_verified_hs: 230e12, ratio: 0.9821, ci_low: 0.94, ci_high: 1.02, verdict: "ok" },
      },
    ],
  });
  await submit(r1);

  // Second checkpoint for the same proxy/models should NOT double-count workers or distinct_rigs,
  // and non-steady interval must be classified as unknown without contaminating DevFee medians.
  const r2 = makeV2Receipt({
    proxy_hash_prefix: "aaaa11112222",
    started_at: now - 3600,
    captured_at: now,
    worker_count: 5,
    models: [
      {
        ...baseModel,
        model: "Antminer S21",
        worker_count: 1,
        asic_api_covered_workers: 1,
        steady_state: false,
        proxy_verified_hs: 100e12,
        asic_reported_hs: 200e12,
        advertised_devfee_pct: 1.8,
        observed_devfee_pct: null,
        hidden_fee_pct: null,
        hidden_fee: null,
      },
    ],
  });
  await submit(r2);

  // Summary counts 2 receipts (not 4 model rows), 3 distinct rigs (p: prefix), 5 total workers, 2.0h interval hours.
  const sum = await get("summary");
  assert.equal(sum.receipts, 2);
  assert.equal(sum.distinct_rigs, 3);
  assert.equal(sum.total_workers_observed, 5);
  assert.equal(sum.audited_hours, 2);

  // Tuning filters isolate exact matching models.
  const under = await get("asics?tuning=underclock");
  assert.deepEqual(under.rows.map((r: { model: string }) => r.model), ["Canaan Avalon Nano 3"]);
  assert.equal(under.rows[0].live.total_workers_observed, 3);
  assert.equal(under.rows[0].live.median_hs, 3.2e12);
  assert.equal(under.rows[0].live.median_pct_of_nameplate, 80);

  const nom = await get("asics?tuning=nominal");
  assert.deepEqual(nom.rows.map((r: { model: string }) => r.model), ["Canaan Avalon Q"]);

  const over = await get("asics?tuning=overclock");
  assert.deepEqual(over.rows.map((r: { model: string }) => r.model), ["Antminer S21"]);

  // Firmware exposes advertised vs gated observed DevFee and tuning breakdown.
  const fwS21 = (await get("firmware?model=Antminer%20S21")).rows[0];
  assert.equal(fwS21.median_advertised_devfee_pct, 1.8);
  assert.equal(fwS21.median_observed_devfee_pct, 1.79);
  assert.deepEqual(fwS21.tuning_breakdown, { nominal: 0, underclock: 0, overclock: 1, unknown: 1 });

  // Dynamic server-side reclassification when catalog nameplate changes (200 -> 230 TH/s moves S21 from overclock to nominal).
  DB.sqlite.prepare("UPDATE asic_catalog SET hashrate_hs = 230000000000000 WHERE model = 'Antminer S21'").run();
  const reclassNom = await get("asics?tuning=nominal");
  assert.ok(reclassNom.rows.some((r: { model: string }) => r.model === "Antminer S21"));

  // Invalid tuning query returns 400.
  const badRes = await worker.fetch(new Request("http://localhost/v1/benchmarks/asics?tuning=turbo"), { DB });
  assert.equal(badRes.status, 400);
});

test("populated v1 database migrates cleanly via 0004_audit_v2.sql and ingests v2 alongside v1", async (t) => {
  t.mock.method(Date, "now", () => now * 1000);
  const sqlite = new DatabaseSync(":memory:");
  t.after(() => sqlite.close());
  for (const m of ["0001_init.sql", "0002_seed_full_catalog.sql", "0003_pro_waitlist.sql"]) {
    sqlite.exec(readFileSync(new URL(`../migrations/${m}`, import.meta.url), "utf8"));
  }

  // Insert a v1 single-rig receipt and a v1 mixed-fleet receipt using the old trigger.
  const v1Single = sample("receipt");
  v1Single.receipt_sha256 = await receiptSHA256(v1Single);
  const v1Mixed = sample("receipt");
  v1Mixed.receipt_id = "22222222222222222222222222222222";
  v1Mixed.worker_count = 5;
  v1Mixed.asic.wallet_hash_prefix = "";
  v1Mixed.asic.model_counts = { "Canaan Avalon Nano 3": 3, "Avalon Q": 1, "Antminer S21": 1 };
  v1Mixed.hashrate.proxy_verified_hs = 200e12;
  v1Mixed.receipt_sha256 = await receiptSHA256(v1Mixed);

  const insertV1 = sqlite.prepare(`
    INSERT INTO asic_receipts (
      receipt_id, receipt_sha256, coin, captured_at, active_mining_sec,
      pool_slug, wan_latency_tier, wan_p50_ms, wan_p95_ms, raw_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
  for (const r of [v1Single, v1Mixed]) {
    insertV1.run(r.receipt_id, r.receipt_sha256, r.coin, r.captured_at, r.active_mining_sec,
      r.pool_slug, r.wan_latency_tier, r.latency.wan_rtt_ms.p50, r.latency.wan_rtt_ms.p95, JSON.stringify(r));
  }

  // Run 0004_audit_v2.sql on the populated DB.
  sqlite.exec(readFileSync(new URL("../migrations/0004_audit_v2.sql", import.meta.url), "utf8"));

  const rowsAfterMig = sqlite.prepare("SELECT receipt_id, schema_version, tuning_bucket, pct_of_nameplate, is_mixed_v1 FROM receipts ORDER BY receipt_id").all() as Array<{
    receipt_id: string; schema_version: string; tuning_bucket: string; pct_of_nameplate: number | null; is_mixed_v1: number;
  }>;
  assert.equal(rowsAfterMig.length, 2);
  assert.equal(rowsAfterMig[0].schema_version, "nrgasic.audit.v1");
  assert.equal(rowsAfterMig[0].tuning_bucket, "unknown");
  assert.equal(rowsAfterMig[0].pct_of_nameplate, 98);
  assert.equal(rowsAfterMig[1].is_mixed_v1, 1);
  assert.equal(rowsAfterMig[1].pct_of_nameplate, null);

  // Wrap sqlite in the minimal Database interface and ingest a v2 receipt.
  const DB = {
    prepare(sql: string) {
      const makeStmt = (values: (string | number | null)[] = []) => ({
        bind: (...next: (string | number | null)[]) => makeStmt(next),
        first: async <T>() => (sqlite.prepare(sql).get(...values) as T | undefined) ?? null,
        all: async <T>() => {
          const results = sqlite.prepare(sql).all(...values).map(r => ({ ...r }) as T);
          return { success: true, results, meta: { changes: 0 } };
        },
        run: async () => {
          const { changes } = sqlite.prepare(sql).run(...values);
          return { success: true, results: [], meta: { changes: Number(changes) } };
        },
      });
      return makeStmt();
    },
    async batch(stmts: Array<{ run: () => Promise<{ success: boolean; results: never[]; meta: { changes: number } }> }>) {
      sqlite.exec("BEGIN");
      try {
        const out = [];
        for (const s of stmts) out.push(await s.run());
        sqlite.exec("COMMIT");
        return out;
      } catch (err) {
        sqlite.exec("ROLLBACK");
        throw err;
      }
    },
  };

  const v2 = makeV2Receipt({ receipt_id: "33333333333333333333333333333333" });
  v2.receipt_sha256 = await receiptSHA256(v2);
  const postRes = await worker.fetch(new Request("http://localhost/v1/audits", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(v2),
  }), { DB });
  assert.equal(postRes.status, 201, await postRes.text());

  const nomRes = await worker.fetch(new Request("http://localhost/v1/benchmarks/asics?tuning=nominal"), { DB });
  assert.equal(nomRes.status, 200);
  const nomData = await nomRes.json() as { data: { rows: Array<{ model: string }> } };
  assert.deepEqual(nomData.data.rows.map(r => r.model), ["Antminer S21"]);
});

test("mixed v1 rows return null nameplate/hashrate medians and do not skew v2 steady-state samples", async (t) => {
  const { get, submit } = fixture(t);

  // Legacy mixed-fleet v1 receipt stamping 200 TH/s onto Canaan Avalon Nano 3 (4 TH/s nameplate).
  const v1Mixed = sample("receipt");
  v1Mixed.receipt_id = "44444444444444444444444444444444";
  v1Mixed.worker_count = 5;
  v1Mixed.asic.model = "Canaan Avalon Nano 3";
  v1Mixed.asic.model_counts = { "Canaan Avalon Nano 3": 3, "Avalon Q": 1, "Antminer S21": 1 };
  v1Mixed.hashrate.proxy_verified_hs = 200e12;
  await submit(v1Mixed);

  const before = (await get("asics?tuning=all")).rows.find((r: { model: string }) => r.model === "Canaan Avalon Nano 3");
  assert.equal(before.live.samples, 1);
  assert.equal(before.live.steady_state_samples, 0);
  assert.equal(before.live.median_hs, null);
  assert.equal(before.live.p25_hs, null);
  assert.equal(before.live.p75_hs, null);
  assert.equal(before.live.median_pct_of_nameplate, null);
  assert.equal(before.live.audited_hours, 1);
  assert.equal(before.median_bandwidth_reduction_pct, 63.57);
  assert.equal(before.live.median_reject_pct, 0.5);
  assert.equal(before.live.median_saved_pct, 0.97);
  assert.equal(before.sv1_to_sv2_compat.receipts, 1);

  // Add a clean v2 steady-state sample for Nano 3 (3.8 TH/s = 95% of 4 TH/s nameplate).
  const baseModel = makeV2Receipt().models[0];
  const v2 = makeV2Receipt({
    receipt_id: "55555555555555555555555555555555",
    worker_count: 1,
    models: [
      {
        ...baseModel,
        model: "Canaan Avalon Nano 3",
        vendor: "canaan",
        firmware_family: "avalon_stock",
        firmware_string: "nano3-25103101",
        worker_count: 1,
        asic_api_covered_workers: 1,
        steady_state: true,
        proxy_verified_hs: 3.8e12,
        asic_reported_hs: 3.8e12,
        advertised_devfee_pct: 0,
        observed_devfee_pct: 0,
        hidden_fee_pct: 0,
        hidden_fee: { asic_reported_hs: 3.8e12, proxy_verified_hs: 3.8e12, ratio: 1, ci_low: 0.95, ci_high: 1.05, verdict: "ok" },
      },
    ],
  });
  await submit(v2);

  const after = (await get("asics?tuning=all")).rows.find((r: { model: string }) => r.model === "Canaan Avalon Nano 3");
  assert.equal(after.live.samples, 2);
  assert.equal(after.live.steady_state_samples, 1);
  assert.equal(after.live.median_hs, 3.8e12);
  assert.equal(after.live.p25_hs, 3.8e12);
  assert.equal(after.live.p75_hs, 3.8e12);
  assert.equal(after.live.median_pct_of_nameplate, 95);
  assert.equal(after.live.audited_hours, 2);
  assert.equal(after.sv1_to_sv2_compat.receipts, 2);
});
