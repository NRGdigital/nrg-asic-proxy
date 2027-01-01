import { asics, firmware, latency, summary } from "./benchmarks.ts";
import { firmwareEntry, metadata, tuningChoices, vendors, windowDays, type TuningFilter } from "./catalog.ts";
import { asicCatalog, firmwareCatalog, getReceipt, insertReceipt, insertWaitlistEntry, liveSamples, type Database } from "./db.ts";
import { ApiError, readReceipt, readWaitlist, validID } from "./validate.ts";

const schema = "nrgasic.api.v1";
const cached = "public, max-age=0, s-maxage=60, stale-while-revalidate=300";
const benchmarks = ["/v1/benchmarks/summary", "/v1/benchmarks/asics", "/v1/benchmarks/firmware", "/v1/benchmarks/latency"];

function allowedOrigin(origin: string) {
  if (origin === "https://nrg.monster" || origin === "https://www.nrg.monster") return true;
  const local = /^http:\/\/(?:localhost|127\.0\.0\.1)(?::(\d+))?$/.exec(origin);
  return local && (local[1] === undefined || (Number(local[1]) >= 1 && Number(local[1]) <= 65535));
}

function cors(request: Request) {
  const headers = new Headers({
    "Vary": "Origin",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Accept",
    "Access-Control-Max-Age": "86400",
  });
  const origin = request.headers.get("Origin");
  if (origin && allowedOrigin(origin)) headers.set("Access-Control-Allow-Origin", origin);
  return headers;
}

function filter(params: URLSearchParams, key: string, choices: readonly string[]) {
  const value = params.get(key);
  if (value !== null && !choices.includes(value)) throw new ApiError("invalid_field");
  return value;
}

async function handle(request: Request, db: Database): Promise<Response> {
  const headers = cors(request);
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers });

  const { pathname: path, searchParams: params } = new URL(request.url);
  const cacheable = request.method === "GET" && path !== "/health";
  headers.set("Cache-Control", cacheable ? cached : "no-store");
  headers.set("Content-Type", "application/json; charset=utf-8");
  const now = Math.floor(Date.now() / 1000);
  const json = (body: unknown, status: number) => new Response(JSON.stringify(body), { status, headers });
  function ok(data: unknown, source: string, status = 200) {
    const meta = {
      source, cache_seconds: cacheable ? 60 : 0,
      ...(path === "/v1/benchmarks/summary" && { window_days: windowDays }),
    };
    return json({ schema, generated_at: now, data, meta }, status);
  }

  try {
    if (path === "/v1/waitlist") {
      if (request.method !== "POST") throw new ApiError("method_not_allowed");
      const entry = await readWaitlist(request);
      if (!entry.honeypot) {
        await insertWaitlistEntry(db, entry, new Date(now * 1000).toISOString());
      }
      // Always return the same idempotent response (never leak whether an email was already registered).
      return ok({
        accepted: true,
        message: "You're on the early access waitlist.",
      }, "d1", 200);
    }

    if (path === "/v1/audits") {
      if (request.method !== "POST") throw new ApiError("method_not_allowed");
      const receipt = await readReceipt(request);
      const inserted = await insertReceipt(db, receipt);
      return ok({
        accepted: true,
        receipt_id: receipt.receipt_id,
        receipt_sha256: receipt.receipt_sha256,
        stored: true,
        duplicate: !inserted,
      }, "d1", inserted ? 201 : 200);
    }

    const lookup = /^\/v1\/audits\/([^/]+)$/.exec(path);
    if (!lookup && path !== "/health" && path !== "/v1/meta" && !benchmarks.includes(path)) {
      throw new ApiError("not_found");
    }
    if (request.method !== "GET") throw new ApiError("method_not_allowed");
    if (lookup) {
      if (!validID(lookup[1])) throw new ApiError("not_found");
      const receipt = await getReceipt(db, lookup[1]);
      if (!receipt) throw new ApiError("not_found");
      return ok(receipt, "d1");
    }
    if (path === "/health") {
      return ok({ status: "ok", service: "nrg-asic-bench-api", version: "0.2.0" }, "worker");
    }
    if (path === "/v1/meta") return ok(metadata, "catalog");

    const coin = filter(params, "coin", metadata.coins);
    if (path === "/v1/benchmarks/firmware") {
      const family = filter(params, "family", metadata.firmware_families);
      const tuning = (filter(params, "tuning", tuningChoices) ?? "all") as TuningFilter;
      const [catalog, entries, samples] = await Promise.all([
        asicCatalog(db), firmwareCatalog(db), liveSamples(db, now, coin, params.get("model"), family),
      ]);
      return ok({
        firmware_catalog: entries.map(firmwareEntry),
        rows: firmware(catalog, samples, tuning),
      }, "d1+catalog");
    }
    if (path === "/v1/benchmarks/asics") {
      filter(params, "vendor", vendors);
      filter(params, "status", metadata.verification_statuses.map(s => s.id));
      filter(params, "tuning", tuningChoices);
      const [catalog, samples] = await Promise.all([asicCatalog(db), liveSamples(db, now, coin)]);
      return ok({ rows: asics(catalog, samples, params) }, "d1+catalog");
    }
    const samples = await liveSamples(db, now, coin);
    if (path === "/v1/benchmarks/latency") return ok({ rows: latency(samples) }, "d1");
    return ok(summary(samples), "d1+catalog");
  } catch (error) {
    headers.set("Cache-Control", "no-store");
    const { code, message, status } = error instanceof ApiError ? error : new ApiError("internal_error");
    return json({ schema, error: { code, message } }, status);
  }
}

export default {
  fetch(request: Request, env: { DB: Database }) {
    return handle(request, env.DB);
  },
};
