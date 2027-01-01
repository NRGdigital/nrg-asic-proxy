export const windowDays = 30;
export const vendors = ["bitmain", "microbt", "canaan", "bitaxe", "other", "unknown"] as const;
export const receiptSchemas = ["nrgasic.audit.v1", "nrgasic.audit.v2"] as const;
export const tuningChoices = ["all", "nominal", "underclock", "overclock"] as const;
export const tuningBuckets = ["nominal", "underclock", "overclock", "unknown"] as const;

export type TuningBucket = typeof tuningBuckets[number];
export type TuningFilter = typeof tuningChoices[number];

export const CATALOG_NAMEPLATE_HS: Record<string, number> = {
  "BTC:Canaan Avalon Nano 3": 4_000_000_000_000,
  "BTC:Canaan Avalon Q": 90_000_000_000_000,
  "BTC:Antminer S23 XP Hyd": 580_000_000_000_000,
  "BTC:Antminer U3S23H": 1_160_000_000_000_000,
  "BTC:Antminer S21 XP": 270_000_000_000_000,
  "BTC:Antminer S21 Pro": 234_000_000_000_000,
  "BTC:Antminer S21": 200_000_000_000_000,
  "BTC:Antminer S19 XP": 141_000_000_000_000,
  "BTC:Antminer S19k Pro": 120_000_000_000_000,
  "BTC:Whatsminer M79S": 1_350_000_000_000_000,
  "BTC:Whatsminer M70S+": 260_000_000_000_000,
  "BTC:Whatsminer M66S": 298_000_000_000_000,
  "BTC:Whatsminer M63S+": 424_000_000_000_000,
  "BTC:Whatsminer M60S+": 210_000_000_000_000,
  "BTC:Whatsminer M50S": 126_000_000_000_000,
  "BTC:Canaan Avalon A16 XP": 300_000_000_000_000,
  "BTC:Canaan Avalon A15": 194_000_000_000_000,
  "BTC:Canaan Avalon A1566HA": 480_000_000_000_000,
  "BTC:Bitaxe Gamma": 1_200_000_000_000,
  "BTC:NerdQAxe++": 4_800_000_000_000,
  "ZEC:Antminer Z15 Pro": 840_000,
  "ZEC:Antminer Z15K": 630_000,
  "ZEC:Antminer Z15": 420_000,
  "ZEC:Antminer Z11": 135_000,
  "ZEC:Innosilicon A9++": 140_000,
  "ZEC:Goldshell Z1 Max": 1_000_000,
};

export function lookupNameplateHs(
  coin: string,
  model: string,
  catalogMap?: Map<string, Asic>,
): number | null {
  const canonical = normalizeModel(model);
  if (!canonical) return null;
  const key = `${coin}:${canonical}`;
  const fromDb = catalogMap?.get(key)?.hashrate_hs;
  if (typeof fromDb === "number" && Number.isFinite(fromDb) && fromDb > 0) return fromDb;
  const fromStatic = CATALOG_NAMEPLATE_HS[key];
  return typeof fromStatic === "number" && Number.isFinite(fromStatic) && fromStatic > 0 ? fromStatic : null;
}

export function classifyTuning(input: {
  proxyVerifiedHs: number;
  workerCount: number;
  nameplateHs: number | null;
  steadyState: boolean;
  isLegacyMixedV1?: boolean;
}): { pctOfNameplate: number | null; tuningBucket: TuningBucket } {
  const { proxyVerifiedHs, workerCount, nameplateHs, steadyState, isLegacyMixedV1 } = input;
  if (
    isLegacyMixedV1
    || !steadyState
    || !Number.isFinite(workerCount) || workerCount <= 0
    || typeof nameplateHs !== "number" || !Number.isFinite(nameplateHs) || nameplateHs <= 0
    || !Number.isFinite(proxyVerifiedHs) || proxyVerifiedHs <= 0
  ) {
    return { pctOfNameplate: null, tuningBucket: "unknown" };
  }
  const perWorkerHs = proxyVerifiedHs / workerCount;
  const rawPct = (perWorkerHs / nameplateHs) * 100;
  // Round to 6 decimals to avoid IEEE-754 drift at exact 85.0% / 110.0% thresholds.
  const pct6 = Math.round(rawPct * 1e6) / 1e6;
  const pctOfNameplate = Math.round(rawPct * 100) / 100;
  if (pct6 < 85) return { pctOfNameplate, tuningBucket: "underclock" };
  if (pct6 <= 110) return { pctOfNameplate, tuningBucket: "nominal" };
  return { pctOfNameplate, tuningBucket: "overclock" };
}

const MODEL_ALIASES: Record<string, string> = {
  "avalon q": "Canaan Avalon Q",
  "avalon nano 3": "Canaan Avalon Nano 3",
  "bitaxe gamma 601": "Bitaxe Gamma",
};

export function normalizeModel(model: string): string {
  const trimmed = (model ?? "").trim();
  if (!trimmed) return "";
  return MODEL_ALIASES[trimmed.toLowerCase()] ?? trimmed;
}

export function modelAliases(canonicalModel: string): string[] {
  const canonical = normalizeModel(canonicalModel);
  const aliases = new Set<string>([canonical]);
  if (canonicalModel.trim()) aliases.add(canonicalModel.trim());
  for (const [alias, target] of Object.entries(MODEL_ALIASES)) {
    if (target === canonical) {
      aliases.add(alias);
      // Common title-case forms stored in historical D1 rows (e.g. "Avalon Q").
      aliases.add(alias.replace(/\b[a-z]/g, ch => ch.toUpperCase()));
    }
  }
  return [...aliases];
}

export const metadata = {
  receipt_schema: "nrgasic.audit.v1",
  supported_receipt_schemas: ["nrgasic.audit.v1", "nrgasic.audit.v2"],
  coins: ["BTC", "ZEC"],
  algorithms: [
    { id: "sha256d", coin: "BTC", unit: "TH/s" },
    { id: "equihash-200-9", coin: "ZEC", unit: "kSol/s" },
  ],
  firmware_families: [
    "bitmain_stock", "whatsminer_stock", "avalon_stock", "braiins_os",
    "vnish", "luxos", "bitaxe_axeos", "unknown",
  ],
  protocol_modes: ["sv1->sv2", "sv1->sv1", "zip301->zip301"],
  tuning_buckets: ["nominal", "underclock", "overclock", "unknown"],
  latency_tiers: [
    { id: "lan", max_ms: 10 },
    { id: "good", max_ms: 60 },
    { id: "fair", max_ms: 150 },
    { id: "high", max_ms: 400 },
    { id: "extreme", max_ms: null },
    { id: "unknown", max_ms: null },
  ],
  verification_statuses: [
    { id: "verified", definition: "Backed by an NRG lab baseline measurement" },
    { id: "community", definition: "At least 5 receipts from at least 3 distinct rigs in the last 30 days" },
    { id: "estimated", definition: "Manufacturer nameplate baseline only (insufficient live receipts)" },
  ],
} as const;

export type Coin = typeof metadata.coins[number];
export type Mode = typeof metadata.protocol_modes[number];
export type Tier = typeof metadata.latency_tiers[number]["id"];

export interface Asic {
  model: string;
  coin: Coin;
  vendor: typeof vendors[number];
  source: "nameplate" | "nrg_lab";
  hashrate_hs: number;
  power_w: number | null;
  j_per_th: number | null;
  j_per_ksol: number | null;
  note: string | null;
  stock_protocol_quirks: string;
}

export interface Firmware {
  firmware_family: typeof metadata.firmware_families[number];
  display_name: string;
  vendor: string;
  native_sv2: number | null;
  asicboost: number | null;
  dev_fee_pct: number | null;
  reflash_required: number | null;
  unlocks_sv2_via_proxy: number | null;
  notes: string;
  catalog_status: "seed_unverified" | "verified";
}

function flag(value: number | null) {
  return value === null ? null : Boolean(value);
}

export function firmwareEntry(row: Firmware) {
  return {
    ...row,
    native_sv2: flag(row.native_sv2),
    asicboost: flag(row.asicboost),
    reflash_required: flag(row.reflash_required),
    unlocks_sv2_via_proxy: flag(row.unlocks_sv2_via_proxy),
  };
}
