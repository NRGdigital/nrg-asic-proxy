import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import worker from "./index.ts";
import { canonicalJSON, receiptSHA256 } from "./canonical.ts";
import { FakeD1 } from "./fake-d1.test-support.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const samplesDir = path.resolve(here, "../../../docs/api-samples");
const btcReceipt = JSON.parse(fs.readFileSync(path.join(samplesDir, "receipt.json"), "utf8"));
const zecReceipt = JSON.parse(fs.readFileSync(path.join(samplesDir, "receipt_zec.json"), "utf8"));

function env() {
  return { DB: new FakeD1() };
}

test("Go<->TS canonical SHA-256 parity on both BTC and ZEC receipts + unescaped '>'", async () => {
  assert.ok(canonicalJSON(btcReceipt).includes('"sv1->sv2"'));
  assert.ok(!canonicalJSON(btcReceipt).includes("\\u003e"));
  assert.equal(await receiptSHA256(btcReceipt), btcReceipt.receipt_sha256);
  assert.equal(await receiptSHA256(zecReceipt), zecReceipt.receipt_sha256);
});

test("CORS allowlist, Vary: Origin, and OPTIONS 204", async () => {
  const e = env();
  const okRes = await worker.fetch(new Request("https://asic-api.nrg.monster/health", {
    headers: { Origin: "https://nrg.monster" },
  }), e);
  assert.equal(okRes.status, 200);
  assert.equal(okRes.headers.get("Access-Control-Allow-Origin"), "https://nrg.monster");
  assert.equal(okRes.headers.get("Vary"), "Origin");
  assert.equal(okRes.headers.get("Cache-Control"), "no-store");

  const localRes = await worker.fetch(new Request("https://asic-api.nrg.monster/v1/meta", {
    headers: { Origin: "http://127.0.0.1:5173" },
  }), e);
  assert.equal(localRes.status, 200);
  assert.equal(localRes.headers.get("Access-Control-Allow-Origin"), "http://127.0.0.1:5173");

  const badRes = await worker.fetch(new Request("https://asic-api.nrg.monster/health", {
    headers: { Origin: "https://evil.example" },
  }), e);
  assert.equal(badRes.headers.get("Access-Control-Allow-Origin"), null);
  assert.equal(badRes.headers.get("Vary"), "Origin");

  const optRes = await worker.fetch(new Request("https://asic-api.nrg.monster/v1/audits", {
    method: "OPTIONS",
    headers: { Origin: "https://www.nrg.monster" },
  }), e);
  assert.equal(optRes.status, 204);
  assert.equal(optRes.headers.get("Access-Control-Allow-Origin"), "https://www.nrg.monster");
});

test("POST /v1/audits handles 201 new, 200 duplicate, 400 tamper/invalid, and 413 oversize", async () => {
  const e = env();
  const post = (body: string) => worker.fetch(new Request("https://asic-api.nrg.monster/v1/audits", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body,
  }), e);

  // 201 Created
  const r1 = await post(JSON.stringify(btcReceipt));
  assert.equal(r1.status, 201);
  const b1 = await r1.json() as { data: { stored: boolean; duplicate: boolean } };
  assert.equal(b1.data.stored, true);
  assert.equal(b1.data.duplicate, false);

  // 200 Duplicate idempotency
  const r2 = await post(JSON.stringify(btcReceipt));
  assert.equal(r2.status, 200);
  const b2 = await r2.json() as { data: { duplicate: boolean } };
  assert.equal(b2.data.duplicate, true);

  // GET /v1/audits/:id
  const getRes = await worker.fetch(new Request(`https://asic-api.nrg.monster/v1/audits/${btcReceipt.receipt_id}`), e);
  assert.equal(getRes.status, 200);

  // 400 sha256_mismatch on tampered field
  const tampered = structuredClone(btcReceipt);
  tampered.shares.accepted += 1;
  const rTamper = await post(JSON.stringify(tampered));
  assert.equal(rTamper.status, 400);
  const bTamper = await rTamper.json() as { error: { code: string } };
  assert.equal(bTamper.error.code, "sha256_mismatch");

  // 400 invalid JSON
  const rBad = await post("{not json");
  assert.equal(rBad.status, 400);

  // 413 payload_too_large (> 262144 bytes)
  const rBig = await post("x".repeat(262145));
  assert.equal(rBig.status, 413);
  const bBig = await rBig.json() as { error: { code: string } };
  assert.equal(bBig.error.code, "payload_too_large");

  // 404 unknown receipt
  const r404 = await worker.fetch(new Request("https://asic-api.nrg.monster/v1/audits/00000000000000000000000000000000"), e);
  assert.equal(r404.status, 404);
});

test("POST /v1/waitlist validates input, drops honeypot silently, and is idempotent without enumeration", async () => {
  const e = env();
  const post = (body: unknown) => worker.fetch(new Request("https://asic-api.nrg.monster/v1/waitlist", {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: "https://nrg.monster" },
    body: JSON.stringify(body),
  }), e);

  const valid = {
    email: "Operator@Example.com",
    fleet_tier: "11-100",
    interests: ["hybrid_splitting", "tor_privacy"],
    models_note: "S21, Avalon Q",
  };

  const r1 = await post(valid);
  assert.equal(r1.status, 200);
  assert.equal(r1.headers.get("Access-Control-Allow-Origin"), "https://nrg.monster");
  assert.equal(r1.headers.get("Cache-Control"), "no-store");
  const j1 = await r1.json() as { data: { accepted: boolean; message: string } };
  assert.equal(j1.data.accepted, true);

  // Duplicate email returns identical response (no enumeration).
  const r2 = await post({ ...valid, email: "operator@example.com" });
  assert.equal(r2.status, 200);
  const j2 = await r2.json() as { data: { accepted: boolean; message: string } };
  assert.deepEqual(j2.data, j1.data);

  // Honeypot silently succeeds without inserting a second row.
  const rBot = await post({ ...valid, email: "bot@example.com", website: "https://spam.invalid" });
  assert.equal(rBot.status, 200);
  const countRow = await e.DB.prepare("SELECT COUNT(*) AS n FROM pro_waitlist").first<{ n: number }>();
  assert.equal(countRow?.n, 1);

  // Invalid email / fleet_tier / empty interests -> 400 invalid_field.
  assert.equal((await post({ ...valid, email: "not-an-email" })).status, 400);
  assert.equal((await post({ ...valid, fleet_tier: "invalid" })).status, 400);
  assert.equal((await post({ ...valid, interests: [] })).status, 400);
});

test("POST /v1/audits rejects SQLi or unsafe characters in pool_slug and route_id", async () => {
  const e = env();
  const post = async (patch: Record<string, unknown>) => {
    const r = structuredClone(btcReceipt);
    Object.assign(r, patch);
    r.receipt_sha256 = await receiptSHA256(r);
    return worker.fetch(new Request("https://asic-api.nrg.monster/v1/audits", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(r),
    }), e);
  };

  const rPool = await post({ pool_slug: "nrg-monster-btc-sv2'; DROP TABLE asic_receipts; --" });
  assert.equal(rPool.status, 400);
  const bPool = await rPool.json() as { error: { code: string } };
  assert.equal(bPool.error.code, "invalid_field");

  const rRoute = await post({ route_id: "bad route; --" });
  assert.equal(rRoute.status, 400);
  const bRoute = await rRoute.json() as { error: { code: string } };
  assert.equal(bRoute.error.code, "invalid_field");
});

test("POST /v1/audits enforces steady-state matched-coverage v2 DevFee gating", async (t) => {
  const e = env();
  t.after(() => e.DB.close());
  let sequence = 0;
  const postV2 = async (modelPatch: Record<string, unknown>) => {
    const r = {
      ...structuredClone(btcReceipt),
      receipt_id: (++sequence).toString(16).padStart(32, "0"),
      schema_version: "nrgasic.audit.v2",
      proxy_hash_prefix: "abcdef123456",
      models: [
        {
          model: "Antminer S21",
          model_source: "asic_api",
          vendor: "bitmain",
          firmware_family: "vnish",
          firmware_string: "Vnish 1.3.6",
          user_agent: "cgminer/4.11.1",
          worker_count: 2,
          asic_api_covered_workers: 2,
          steady_state: true,
          proxy_verified_hs: 400e12,
          asic_reported_hs: 408e12,
          interval_sec: 3600,
          delta_shares_accepted: 100,
          delta_shares_rejected: 0,
          delta_shares_saved: 0,
          delta_bytes_in: 1000,
          delta_bytes_out: 2000,
          advertised_devfee_pct: 1.8,
          observed_devfee_pct: 1.96,
          hidden_fee_pct: 1.96,
          ...modelPatch,
        },
      ],
    };
    r.receipt_sha256 = await receiptSHA256(r);
    return worker.fetch(new Request("https://asic-api.nrg.monster/v1/audits", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(r),
    }), e);
  };

  // Reject observed devfee when steady_state=false.
  assert.equal((await postV2({ steady_state: false })).status, 400);
  // Small fleets require full coverage; large fleets require at least 90%.
  assert.equal((await postV2({ asic_api_covered_workers: 1 })).status, 400);
  assert.equal((await postV2({ worker_count: 5, asic_api_covered_workers: 4 })).status, 400);
  assert.equal((await postV2({ worker_count: 57, asic_api_covered_workers: 50 })).status, 400);
  assert.equal((await postV2({ worker_count: 57, asic_api_covered_workers: 55 })).status, 201);
  // Accept when null/omitted under non-steady or partial coverage.
  assert.equal((await postV2({ steady_state: false, observed_devfee_pct: null, hidden_fee_pct: null })).status, 201);
});
