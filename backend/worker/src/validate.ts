import { receiptSHA256 } from "./canonical.ts";
import { metadata, receiptSchemas, vendors } from "./catalog.ts";

export function hasMatchedCoverage(workerCount: number, covered: number): boolean {
  return workerCount > 0 && covered >= 0 && covered <= workerCount
    && (workerCount < 10 ? covered === workerCount : covered / workerCount >= 0.9);
}

const errors = {
  invalid_json: [400, "Expected a JSON object"],
  unsupported_schema: [400, "Expected schema_version nrgasic.audit.v1 or nrgasic.audit.v2"],
  invalid_receipt_id: [400, "Expected 32 lowercase hexadecimal characters"],
  sha256_mismatch: [400, "receipt_sha256 does not match canonical payload digest"],
  invalid_field: [400, "Invalid field value"],
  payload_too_large: [413, "Receipt exceeds 262144 bytes"],
  not_found: [404, "Route or receipt not found"],
  method_not_allowed: [405, "Method not allowed for this route"],
  internal_error: [500, "Internal server error"],
} as const;

export class ApiError extends Error {
  readonly code: keyof typeof errors;
  readonly status: number;

  constructor(code: keyof typeof errors) {
    super(errors[code][1]);
    this.code = code;
    this.status = errors[code][0];
  }
}

const maxBytes = 262144;

async function readBody(request: Request): Promise<unknown> {
  if (Number(request.headers.get("Content-Length")) > maxBytes) throw new ApiError("payload_too_large");
  if (!request.body) throw new ApiError("invalid_json");

  // Limit bytes as they arrive, including when the header is missing or too small.
  const reader = request.body.getReader();
  const buffer = new Uint8Array(maxBytes);
  let used = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (used + value.byteLength > maxBytes) {
        void reader.cancel().catch(() => {});
        throw new ApiError("payload_too_large");
      }
      buffer.set(value, used);
      used += value.byteLength;
    }
    const text = new TextDecoder("utf-8", { fatal: true }).decode(buffer.subarray(0, used));
    return JSON.parse(text);
  } catch (error) {
    if (error instanceof ApiError) throw error;
    throw new ApiError("invalid_json");
  } finally {
    reader.releaseLock();
  }
}

type Guard<T> = (value: unknown) => value is T;
type Checked<G> = G extends Guard<infer T> ? T : never;

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

// Derive the TypeScript type from the same checks used at the wire boundary.
function shape<F extends Record<string, Guard<unknown>>>(fields: F): Guard<{ [K in keyof F]: Checked<F[K]> }> {
  const checks = Object.entries(fields);
  return (value): value is { [K in keyof F]: Checked<F[K]> } =>
    isObject(value) && checks.every(([key, valid]) => valid(value[key]));
}

function oneOf<const T extends string>(choices: readonly T[]): Guard<T> {
  return (value): value is T => typeof value === "string" && choices.includes(value as T);
}

function nullable<T>(check: Guard<T>): Guard<T | null> {
  return (value): value is T | null => value === null || check(value);
}

function optional<T>(check: Guard<T>): Guard<T | undefined> {
  return (value): value is T | undefined => value === undefined || check(value);
}

const str = (value: unknown): value is string => typeof value === "string";
const safeSlug = (value: unknown): value is string => str(value) && /^[A-Za-z0-9._:/-]{1,96}$/.test(value);
const bool = (value: unknown): value is boolean => typeof value === "boolean";
const finite = (value: unknown): value is number => typeof value === "number" && Number.isFinite(value);
const metric = (value: unknown): value is number => finite(value) && value >= 0;
const signedPct = (value: unknown): value is number => finite(value) && Math.abs(value) <= 1000;
const count = (value: unknown): value is number => metric(value) && Number.isSafeInteger(value);
const hashPrefix12 = (value: unknown): value is string => str(value) && /^[a-f0-9]{12}$/.test(value);
const protocol = oneOf(["sv1", "sv2", "zip301"]);

export function validID(value: unknown): value is string {
  return str(value) && /^[a-f0-9]{32}$/.test(value);
}

const rtt = shape({ samples: count, min: metric, avg: metric, p50: metric, p95: metric, max: metric });
const pool = shape({
  id: safeSlug, label: str, slug: safeSlug, protocol, tls: bool, encrypted: bool,
  target_weight_pct: (value): value is number => metric(value) && value <= 100,
  shares_accepted: count, shares_rejected: count, wan_rtt_ms: rtt,
});

const hiddenFee = nullable(shape({
  asic_reported_hs: metric, proxy_verified_hs: metric,
  ratio: (value): value is number => metric(value) && value > 0,
  ci_low: metric, ci_high: metric, verdict: oneOf(["ok", "suspected", "insufficient_data"]),
}));

const isInterval = shape({
  interval_sec: count,
  delta_shares_submitted_lan: count,
  delta_shares_accepted: count,
  delta_shares_rejected: count,
  delta_shares_saved: count,
  delta_shares_lost_outage: count,
  delta_lan_in_bytes: count,
  delta_lan_out_bytes: count,
  delta_wan_in_bytes: count,
  delta_wan_out_bytes: count,
  bandwidth_reduction_pct: (value): value is number => finite(value) && Math.abs(value) <= 100,
});

const isReceiptModel = shape({
  model: str,
  model_source: oneOf(["user_agent", "asic_api", "cli", "unknown"]),
  vendor: oneOf(vendors),
  firmware_family: oneOf(metadata.firmware_families),
  firmware_string: str,
  user_agent: str,
  worker_count: count,
  asic_api_covered_workers: count,
  steady_state: bool,
  proxy_verified_hs: metric,
  asic_reported_hs: nullable(metric),
  interval_sec: count,
  delta_shares_submitted_lan: optional(count),
  delta_shares_accepted: count,
  delta_shares_rejected: count,
  delta_shares_saved: count,
  delta_bytes_in: count,
  delta_bytes_out: count,
  delta_lan_bytes_in: optional(count),
  delta_lan_bytes_out: optional(count),
  bandwidth_reduction_pct: optional((value): value is number => finite(value) && Math.abs(value) <= 100),
  advertised_devfee_pct: optional(nullable(metric)),
  observed_devfee_pct: optional(nullable(signedPct)),
  hidden_fee_pct: optional(nullable(signedPct)),
  hidden_fee: optional(hiddenFee),
});

export type ReceiptModel = Checked<typeof isReceiptModel>;

const isReceipt = shape({
  schema_version: str, receipt_id: validID, receipt_sha256: str,
  proxy_version: str,
  proxy_hash_prefix: optional(hashPrefix12),
  setup_mode: oneOf(["rig", "server"]), route_id: safeSlug,
  coin: oneOf(metadata.coins),
  algorithm: oneOf(metadata.algorithms.map(a => a.id)),
  hashrate_unit: oneOf(metadata.algorithms.map(a => a.unit)),
  protocol_mode: oneOf(metadata.protocol_modes), upstream_protocol: protocol,
  upstream_mode: oneOf(["passthrough", "aggregate", "sv2-per-asic", "sv2-aggregate"]),
  pool_slug: safeSlug, wan_latency_tier: oneOf(metadata.latency_tiers.map(tier => tier.id)),
  started_at: count, captured_at: count, duration_sec: count, active_mining_sec: count, worker_count: count,
  interval: optional(isInterval),
  models: optional((value): value is ReceiptModel[] => Array.isArray(value) && value.length > 0 && value.every(isReceiptModel)),
  asic: shape({
    model: str, model_source: oneOf(["user_agent", "asic_api", "cli", "unknown"]),
    vendor: oneOf(vendors), firmware_family: oneOf(metadata.firmware_families),
    firmware_string: str, user_agent: str,
    wallet_hash_prefix: (value): value is string => str(value) && /^(?:[a-f0-9]{12})?$/.test(value),
    nameplate_hs: nullable(metric),
  }),
  hashrate: shape({
    proxy_verified_hs: metric, asic_reported_hs: nullable(metric), asic_api_samples: count,
    ci_low_hs: metric, ci_high_hs: metric,
    accuracy_status: oneOf(["insufficient_data", "baseline", "high_confidence"]),
  }),
  shares: shape({
    submitted_lan: count, forwarded_wan: count, filtered_below_upstream_target: count,
    accepted: count, rejected: count, dropped_stale_local: count, dropped_duplicate_local: count,
    lost_during_outage: count, accepted_work_sum: str,
  }),
  latency: shape({ lan_rtt_ms: rtt, wan_rtt_ms: rtt, sv2_handshake_ms: nullable(metric) }),
  bandwidth: shape({
    lan_in_bytes: count, lan_out_bytes: count, wan_in_bytes: count, wan_out_bytes: count,
    reduction_pct: (value): value is number => finite(value) && Math.abs(value) <= 100,
    breakdown: shape({
      aggregation_bytes_saved: count, share_filter_bytes_saved: count, sv2_framing_bytes_saved: count,
    }),
  }),
  outage: shape({
    events: count, total_sec: metric, resumed_sessions: count,
    keepalive_jobs_issued: count, lost_shares: count,
  }),
  hidden_fee: hiddenFee,
  pools: (value): value is Checked<typeof pool>[] => Array.isArray(value) && value.every(pool),
  capabilities: shape({
    asic_api: bool, multi_worker: bool, aggregation: bool,
    sv2_translation: bool, pool_splitting: bool, agent_heartbeat: bool,
  }),
});

export type Receipt = Checked<typeof isReceipt>;

// Additive fields are allowed in v1, but a client must never submit raw identifiers.
function hasPrivateFields(value: unknown): boolean {
  if (Array.isArray(value)) return value.some(hasPrivateFields);
  if (!isObject(value)) return false;
  return Object.entries(value).some(([key, item]) =>
    (key !== "wallet_hash_prefix" && /(?:^|_)(?:wallet|ip)(?:_?address|_?addr|$)/i.test(key))
    || hasPrivateFields(item));
}

export async function readReceipt(request: Request): Promise<Receipt> {
  const value = await readBody(request);
  if (!isObject(value)) throw new ApiError("invalid_json");
  if (!(receiptSchemas as readonly string[]).includes(str(value.schema_version) ? value.schema_version : "")) {
    throw new ApiError("unsupported_schema");
  }
  if (!validID(value.receipt_id)) throw new ApiError("invalid_receipt_id");

  let digest: string;
  try {
    digest = await receiptSHA256(value);
  } catch (error) {
    // A valid JSON exponent can overflow a JS number. Never hash it as null.
    if (error instanceof TypeError || error instanceof RangeError) throw new ApiError("invalid_field");
    throw error;
  }
  if (digest !== value.receipt_sha256) throw new ApiError("sha256_mismatch");
  if (!isReceipt(value) || hasPrivateFields(value)) throw new ApiError("invalid_field");
  if (value.schema_version === "nrgasic.audit.v2") {
    if (!value.proxy_hash_prefix || !value.models || value.models.length === 0) {
      throw new ApiError("invalid_field");
    }
    for (const m of value.models) {
      if (m.asic_api_covered_workers > m.worker_count) throw new ApiError("invalid_field");
      const fullSteady = m.steady_state && hasMatchedCoverage(m.worker_count, m.asic_api_covered_workers);
      const hasObsFee = (m.observed_devfee_pct !== null && m.observed_devfee_pct !== undefined)
        || (m.hidden_fee_pct !== null && m.hidden_fee_pct !== undefined);
      if (!fullSteady && hasObsFee) throw new ApiError("invalid_field");
    }
  }
  const algorithm = metadata.algorithms.find(item => item.coin === value.coin);
  if (algorithm?.id !== value.algorithm || algorithm.unit !== value.hashrate_unit) {
    throw new ApiError("invalid_field");
  }
  return value;
}

const WAITLIST_FLEET_TIERS = [
  "1-10",
  "11-100",
  "101-1000",
  "1000+",
] as const;

const WAITLIST_INTERESTS = [
  "hybrid_splitting",
  "tor_privacy",
  "enterprise_multisite",
] as const;

export interface ValidatedWaitlist {
  honeypot: boolean;
  email: string;
  fleet_tier: string;
  interests: string[];
  models_note: string;
  source: string;
  turnstileToken: string;
}

export async function readWaitlist(request: Request): Promise<ValidatedWaitlist> {
  const value = await readBody(request);
  if (!isObject(value)) throw new ApiError("invalid_json");

  // Silent honeypot drop: pretend success without persisting bot submissions.
  if (str(value.website) && value.website.trim() !== "") {
    return {
      honeypot: true,
      email: "",
      fleet_tier: "1-10",
      interests: [],
      models_note: "",
      source: "benchmarks_page",
      turnstileToken: "",
    };
  }

  const email = str(value.email) ? value.email.trim().toLowerCase() : "";
  if (!email || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
    throw new ApiError("invalid_field");
  }

  const fleet_tier = str(value.fleet_tier) ? value.fleet_tier.trim() : "";
  if (!(WAITLIST_FLEET_TIERS as readonly string[]).includes(fleet_tier)) {
    throw new ApiError("invalid_field");
  }

  const rawInterests = Array.isArray(value.interests) ? value.interests : [];
  const interests = [...new Set(rawInterests.filter((item): item is string =>
    typeof item === "string" && (WAITLIST_INTERESTS as readonly string[]).includes(item)))];
  if (interests.length === 0) {
    throw new ApiError("invalid_field");
  }

  const models_note = str(value.models_note) ? value.models_note.trim().slice(0, 200) : "";
  const source = str(value.source) && /^[a-z0-9_-]{1,40}$/i.test(value.source.trim())
    ? value.source.trim()
    : "benchmarks_page";
  const turnstileToken = str(value["cf-turnstile-response"]) ? value["cf-turnstile-response"].trim() : "";

  return { honeypot: false, email, fleet_tier, interests, models_note, source, turnstileToken };
}
