package config

// PoolPreset describes a verified, zero-placeholder mining pool preset shown in
// the browser Setup Wizard and CLI helpers.
type PoolPreset struct {
	ID                   string `json:"id"`
	Label                string `json:"label"`
	Coin                 string `json:"coin"`
	Protocol             string `json:"protocol"` // "sv1" | "sv2"
	URL                  string `json:"url"`
	RequiresAuthorityKey bool   `json:"requires_authority_key,omitempty"`
	Recommended          bool   `json:"recommended,omitempty"`
	Notes                string `json:"notes,omitempty"`
}

// DefaultPresets returns the built-in pool presets for BTC (default) and optional ZEC.
func DefaultPresets() []PoolPreset {
	return []PoolPreset{
		{
			ID:          "nrg-datum-sv2",
			Label:       "NRG Monster DATUM (Stratum V2)",
			Coin:        "BTC",
			Protocol:    "sv2",
			URL:         "stratum2+tcp://datum.nrg.monster:34267/9bR2xDqm2fDe6vLjjGf6uKKAuGgsGTAAXZ2ZgBnUD1rb29wFkjd",
			Recommended: true,
			Notes:       "1% TIDES, 0% NRG, DATUM block templates, encrypted SV2 Noise_NX, verified live",
		},
		{
			ID:       "nrg-btc-sv2",
			Label:    "NRG Monster GridPool (Stratum V2)",
			Coin:     "BTC",
			Protocol: "sv2",
			URL:      "stratum2+tcp://btc.nrg.monster:34265/9cDaR9d6NHV7BkkQLLJg2xY6kX6YUrPbwGTFEhT3HKkxxnmbriA",
			Notes:    "0% fee, encrypted SV2 Noise_NX, verified live",
		},
		{
			ID:       "nrg-solo-sv2",
			Label:    "NRG Monster Solo (Stratum V2)",
			Coin:     "BTC",
			Protocol: "sv2",
			URL:      "stratum2+tcp://solo.nrg.monster:34266/9b649aR917UDhrXTa9vSdrjKK4qRzqmzyhiPVcWckMLtWV8vDTD",
			Notes:    "1% fee / 99% finder payout, encrypted SV2 Noise_NX, verified live",
		},
		{
			ID:       "braiins-sv2",
			Label:    "Braiins Pool (Stratum V2)",
			Coin:     "BTC",
			Protocol: "sv2",
			URL:      "stratum2+tcp://stratum.braiins.com:3333/9awtMD5KQgvRUh2yFbjVeT7b6hjipWcAsQHd6wEhgtDT9soosna",
			Notes:    "Encrypted SV2; requires Braiins account worker name",
		},
		{
			ID:                   "demand-sv2",
			Label:                "DEMAND / DMND (Stratum V2)",
			Coin:                 "BTC",
			Protocol:             "sv2",
			URL:                  "stratum2+tcp://pool.dmnd.work:20000",
			RequiresAuthorityKey: true,
			Notes:                "Paste your DMND authority public key from join.dmnd.work",
		},
		{
			ID:       "foundry-sv1",
			Label:    "Foundry USA (Stratum V1)",
			Coin:     "BTC",
			Protocol: "sv1",
			URL:      "stratum+tcp://btc.foundryusapool.com:3333",
			Notes:    "Classic SV1; requires Foundry account worker name",
		},
		{
			ID:       "antpool-sv1",
			Label:    "Antpool (Stratum V1)",
			Coin:     "BTC",
			Protocol: "sv1",
			URL:      "stratum+tcp://ss.antpool.com:3333",
			Notes:    "Classic SV1; requires Antpool account worker name",
		},
		{
			ID:       "f2pool-sv1",
			Label:    "F2Pool (Stratum V1)",
			Coin:     "BTC",
			Protocol: "sv1",
			URL:      "stratum+tcp://btc.f2pool.com:1314",
			Notes:    "Classic SV1; requires F2Pool account worker name",
		},
		{
			ID:       "nrg-btc-sv1",
			Label:    "NRG Monster GridPool (Stratum V1)",
			Coin:     "BTC",
			Protocol: "sv1",
			URL:      "stratum+tcp://btc.nrg.monster:3337",
			Notes:    "0% fee, classic SV1 high-latency mode",
		},
		{
			ID:       "nrg-solo-sv1",
			Label:    "NRG Monster Solo (Stratum V1)",
			Coin:     "BTC",
			Protocol: "sv1",
			URL:      "stratum+tcp://solo.nrg.monster:3336",
			Notes:    "1% fee / 99% finder payout, classic SV1 solo",
		},
		{
			ID:       "2miners-zec",
			Label:    "2Miners ZEC (ZIP-301, optional)",
			Coin:     "ZEC",
			Protocol: "sv1",
			URL:      "stratum+tcp://zec.2miners.com:1010",
			Notes:    "Optional Zcash Equihash (200,9); disabled unless selected",
		},
		{
			ID:       "viabtc-zec",
			Label:    "ViaBTC ZEC (ZIP-301, optional)",
			Coin:     "ZEC",
			Protocol: "sv1",
			URL:      "stratum+tcp://zec.viabtc.io:3333",
			Notes:    "Optional Zcash Equihash (200,9); disabled unless selected",
		},
	}
}
