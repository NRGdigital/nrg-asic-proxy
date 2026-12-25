import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test, type TestContext } from "node:test";
import { receiptSHA256 } from "./canonical.ts";
import { FakeD1 } from "./fake-d1.test-support.ts";
import worker from "./index.ts";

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
    receipts: 0, distinct_rigs: 0, audited_hours: 0,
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
      samples: 1, distinct_rigs: 1, audited_hours: 1,
      median_hs: 830000, p25_hs: 830000, p75_hs: 830000,
      median_pct_of_nameplate: 98.81, median_reject_pct: 0.44, median_saved_pct: 2.02,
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
