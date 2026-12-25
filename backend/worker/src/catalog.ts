export const windowDays = 30;
export const vendors = ["bitmain", "microbt", "canaan", "bitaxe", "other", "unknown"] as const;

export const metadata = {
  receipt_schema: "nrgasic.audit.v1",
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
