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
