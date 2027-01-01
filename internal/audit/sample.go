package audit

// SampleBTCReceipt returns a deterministic finalized Bitcoin SV1->SV2 receipt
// used for docs/api-samples/receipt.json and Go<->TS canonical SHA-256 parity tests.
func SampleBTCReceipt() *Receipt {
	nameplate := 4e12
	reported := 4.02e12
	handshake := 148.5
	r := &Receipt{
		SchemaVersion:    SchemaVersionV1,
		ReceiptID:        "0123456789abcdef0123456789abcdef",
		ProxyVersion:     "0.1.0-dev",
		SetupMode:        "rig",
		RouteID:          "btc-sha256d",
		Coin:             "BTC",
		Algorithm:        "sha256d",
		HashrateUnit:     "TH/s",
		ProtocolMode:     "sv1->sv2",
		UpstreamProtocol: "sv2",
		UpstreamMode:     "sv2-per-asic",
		PoolSlug:         "braiins-sv2",
		WANLatencyTier:   LatencyTier(212.4, 1200),
		StartedAt:        1766530000,
		CapturedAt:       1766533600,
		DurationSec:      3600,
		ActiveMiningSec:  3595,
		WorkerCount:      1,
		ASIC: ReceiptASIC{
			Model:            "Canaan Avalon Nano 3",
			ModelSource:      "asic_api",
			Vendor:           "canaan",
			FirmwareFamily:   "avalon_stock",
			FirmwareString:   "24062101_4ec6bb0_211fc46",
			UserAgent:        "cgminer/4.11.1",
			WalletHashPrefix: "a1b2c3d4e5f6",
			NameplateHS:      &nameplate,
		},
		Hashrate: ReceiptHashrate{
			ProxyVerifiedHS: 3.92e12,
			ASICReportedHS:  &reported,
			ASICAPISamples:  240,
			CILowHS:         3.70e12,
			CIHighHS:        4.14e12,
			AccuracyStatus:  "high_confidence",
		},
		Shares: ReceiptShares{
			SubmittedLAN:                1240,
			ForwardedWAN:                1200,
			FilteredBelowUpstreamTarget: 28,
			Accepted:                    1194,
			Rejected:                    6,
			DroppedStaleLocal:           9,
			DroppedDuplicateLocal:       3,
			LostDuringOutage:            0,
			AcceptedWorkSum:             "14092800000000000",
		},
		Latency: ReceiptLatency{
			LANRTTMS:       RTTStats{Samples: 240, Min: 1.2, Avg: 2.8, P50: 2.5, P95: 5.1, Max: 11.4},
			WANRTTMS:       RTTStats{Samples: 1200, Min: 162.0, Avg: 218.7, P50: 212.4, P95: 341.0, Max: 612.8},
			SV2HandshakeMS: &handshake,
		},
		Bandwidth: ReceiptBandwidth{
			LANInBytes:   420000,
			LANOutBytes:  980000,
			WANInBytes:   164000,
			WANOutBytes:  346000,
			ReductionPct: BandwidthReductionPct(420000, 980000, 164000, 346000),
			Breakdown: ReceiptBandwidthBreakdown{
				AggregationBytesSaved: 0,
				ShareFilterBytesSaved: 18200,
				SV2FramingBytesSaved:  871800,
			},
		},
		Outage: ReceiptOutage{
			Events:              1,
			TotalSec:            18.4,
			ResumedSessions:     1,
			KeepaliveJobsIssued: 0,
			LostShares:          0,
		},
		HiddenFee: &ReceiptHiddenFee{
			ASICReportedHS:  reported,
			ProxyVerifiedHS: 3.92e12,
			Ratio:           1.0255,
			CILow:           0.971,
			CIHigh:          1.086,
			Verdict:         "ok",
		},
		Pools: []ReceiptPool{
			{
				ID:              "pool-1",
				Label:           "Braiins Pool",
				Slug:            "braiins-sv2",
				Protocol:        "sv2",
				TLS:             false,
				Encrypted:       true,
				TargetWeightPct: 100,
				SharesAccepted:  1194,
				SharesRejected:  6,
				WANRTTMS:        RTTStats{Samples: 1200, Min: 162.0, Avg: 218.7, P50: 212.4, P95: 341.0, Max: 612.8},
			},
		},
		Capabilities: ReceiptCapabilities{
			ASICAPI:        true,
			MultiWorker:    true,
			Aggregation:    false,
			SV2Translation: true,
			PoolSplitting:  true,
			AgentHeartbeat: false,
		},
	}
	if err := Finalize(r); err != nil {
		panic(err)
	}
	return r
}

// SampleZECReceipt returns a deterministic finalized Zcash ZIP-301 receipt
// used for docs/api-samples/receipt_zec.json and Go<->TS canonical SHA-256 parity tests.
func SampleZECReceipt() *Receipt {
	nameplate := 840000.0
	r := &Receipt{
		SchemaVersion:    SchemaVersionV1,
		ReceiptID:        "fedcba9876543210fedcba9876543210",
		ProxyVersion:     "0.1.0-dev",
		SetupMode:        "rig",
		RouteID:          "zec-equihash",
		Coin:             "ZEC",
		Algorithm:        "equihash-200-9",
		HashrateUnit:     "kSol/s",
		ProtocolMode:     "zip301->zip301",
		UpstreamProtocol: "zip301",
		UpstreamMode:     "aggregate",
		PoolSlug:         "nrg-monster-zec",
		WANLatencyTier:   LatencyTier(44.2, 680),
		StartedAt:        1766530000,
		CapturedAt:       1766533600,
		DurationSec:      3600,
		ActiveMiningSec:  3580,
		WorkerCount:      1,
		ASIC: ReceiptASIC{
			Model:            "Antminer Z15 Pro",
			ModelSource:      "user_agent",
			Vendor:           "bitmain",
			FirmwareFamily:   "bitmain_stock",
			FirmwareString:   "Z15Pro-stock-2026",
			UserAgent:        "bmminer-z15pro/1.0.0",
			WalletHashPrefix: "f6e5d4c3b2a1",
			NameplateHS:      &nameplate,
		},
		Hashrate: ReceiptHashrate{
			ProxyVerifiedHS: 830000,
			ASICReportedHS:  nil,
			ASICAPISamples:  0,
			CILowHS:         770000,
			CIHighHS:        890000,
			AccuracyStatus:  "high_confidence",
		},
		Shares: ReceiptShares{
			SubmittedLAN:                694,
			ForwardedWAN:                680,
			FilteredBelowUpstreamTarget: 0,
			Accepted:                    677,
			Rejected:                    3,
			DroppedStaleLocal:           11,
			DroppedDuplicateLocal:       3,
			LostDuringOutage:            0,
			AcceptedWorkSum:             "2971400000",
		},
		Latency: ReceiptLatency{
			LANRTTMS:       RTTStats{Samples: 0},
			WANRTTMS:       RTTStats{Samples: 680, Min: 29.5, Avg: 47.8, P50: 44.2, P95: 76.5, Max: 149.2},
			SV2HandshakeMS: nil,
		},
		Bandwidth: ReceiptBandwidth{
			LANInBytes:   2040000,
			LANOutBytes:  310000,
			WANInBytes:   1990000,
			WANOutBytes:  298000,
			ReductionPct: BandwidthReductionPct(2040000, 310000, 1990000, 298000),
			Breakdown: ReceiptBandwidthBreakdown{
				AggregationBytesSaved: 21000,
				ShareFilterBytesSaved: 41000,
				SV2FramingBytesSaved:  0,
			},
		},
		Outage: ReceiptOutage{
			Events:              0,
			TotalSec:            0,
			ResumedSessions:     0,
			KeepaliveJobsIssued: 0,
			LostShares:          0,
		},
		HiddenFee: nil,
		Pools: []ReceiptPool{
			{
				ID:              "pool-1",
				Label:           "NRG Monster ZEC",
				Slug:            "nrg-monster-zec",
				Protocol:        "zip301",
				TLS:             false,
				Encrypted:       false,
				TargetWeightPct: 100,
				SharesAccepted:  677,
				SharesRejected:  3,
				WANRTTMS:        RTTStats{Samples: 680, Min: 29.5, Avg: 47.8, P50: 44.2, P95: 76.5, Max: 149.2},
			},
		},
		Capabilities: ReceiptCapabilities{
			ASICAPI:        false,
			MultiWorker:    true,
			Aggregation:    true,
			SV2Translation: false,
			PoolSplitting:  true,
			AgentHeartbeat: false,
		},
	}
	if err := Finalize(r); err != nil {
		panic(err)
	}
	return r
}
