package audit

import (
	"flag"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var updateSamples = flag.Bool("update", false, "regenerate docs/api-samples/receipt*.json")

func TestCanonicalParityCases(t *testing.T) {
	// Key sorting and disabled HTML escaping (critical for "sv1->sv2" and "<>&").
	obj := map[string]any{
		"z": "sv1->sv2",
		"a": "<tag>&val",
		"n": math.Copysign(0, -1),
		"f": 1e21,
		"s": 0.000001,
	}
	got, err := CanonicalJSON(obj)
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	const want = `{"a":"<tag>&val","f":1e+21,"n":0,"s":0.000001,"z":"sv1->sv2"}`
	if string(got) != want {
		t.Fatalf("CanonicalJSON mismatch:\ngot : %s\nwant: %s", got, want)
	}
}

func TestReceiptTamperAndPrivacy(t *testing.T) {
	r := SampleBTCReceipt()
	raw, err := MarshalPretty(r)
	if err != nil {
		t.Fatalf("MarshalPretty: %v", err)
	}
	claimed, computed, ok, err := VerifyReceiptSHA256(raw)
	if err != nil || !ok {
		t.Fatalf("VerifyReceiptSHA256 failed: ok=%v claimed=%s computed=%s err=%v", ok, claimed, computed, err)
	}
	if !strings.Contains(string(raw), `"protocol_mode": "sv1->sv2"`) {
		t.Fatal("expected unescaped sv1->sv2 in serialized receipt")
	}

	tampered := strings.Replace(string(raw), `"accepted": 1194`, `"accepted": 9999`, 1)
	if _, _, ok, err := VerifyReceiptSHA256([]byte(tampered)); err != nil || ok {
		t.Fatalf("expected tampered receipt to fail verification (ok=%v err=%v)", ok, err)
	}

	// Privacy checks: no dots in wallet_hash_prefix, no raw IPv4 strings anywhere.
	if strings.Contains(r.ASIC.WalletHashPrefix, ".") {
		t.Fatalf("wallet_hash_prefix must not contain '.': %q", r.ASIC.WalletHashPrefix)
	}
	ipRe := regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	if m := ipRe.FindString(string(raw)); m != "" {
		t.Fatalf("found raw IPv4 pattern %q in receipt JSON", m)
	}
}

func TestConsentLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "consent.json")
	got, err := LoadConsent(path)
	if err != nil || got != nil {
		t.Fatalf("missing consent should return (nil, nil), got (%v, %v)", got, err)
	}
	if optedOut, err := IsTelemetryOptedOut(path); err != nil || optedOut {
		t.Fatalf("missing consent.json must default to enabled (optedOut=false), got (%v, %v)", optedOut, err)
	}

	const url = "https://asic-api.nrg.monster/v1/audits"
	if err := SaveOptOut(path, url); err != nil {
		t.Fatalf("SaveOptOut: %v", err)
	}
	if optedOut, err := IsTelemetryOptedOut(path); err != nil || !optedOut {
		t.Fatalf("SaveOptOut should persist optedOut=true, got (%v, %v)", optedOut, err)
	}
	loaded, err := LoadConsent(path)
	if err != nil || !loaded.IsOptedOut() || loaded.Valid(url) {
		t.Fatalf("opted-out consent invalid state: %+v err=%v", loaded, err)
	}
	if err := ClearOptOut(path); err != nil {
		t.Fatalf("ClearOptOut: %v", err)
	}
	if optedOut, err := IsTelemetryOptedOut(path); err != nil || optedOut {
		t.Fatalf("ClearOptOut should restore default-on (optedOut=false), got (%v, %v)", optedOut, err)
	}

	// Legacy valid consent record remains parseable and respects URL/version checks.
	c := &Consent{Version: ConsentVersion, GrantedAt: 1766530000, Scope: ConsentScope, ReportURL: url}
	if err := SaveConsent(path, c); err != nil {
		t.Fatalf("SaveConsent: %v", err)
	}
	loaded, err = LoadConsent(path)
	if err != nil || !loaded.Valid(url) || loaded.IsOptedOut() {
		t.Fatalf("loaded consent should be valid: %+v err=%v", loaded, err)
	}
	if loaded.Valid("https://other.example/v1/audits") {
		t.Fatal("URL mismatch must invalidate consent")
	}
	badVer := *loaded
	badVer.Version = ConsentVersion + 1
	if badVer.Valid(url) {
		t.Fatal("version mismatch must invalidate consent")
	}
	if err := RevokeConsent(path); err != nil {
		t.Fatalf("RevokeConsent: %v", err)
	}
	if after, err := LoadConsent(path); err != nil || after != nil {
		t.Fatalf("expected nil after revoke, got (%v, %v)", after, err)
	}

	// Corrupt consent.json must fail closed (optedOut=true, non-nil error).
	if err := os.WriteFile(path, []byte("{not-json"), 0o600); err != nil {
		t.Fatalf("write corrupt consent.json: %v", err)
	}
	if optedOut, err := IsTelemetryOptedOut(path); err == nil || !optedOut {
		t.Fatalf("corrupt consent.json must fail closed, got (%v, %v)", optedOut, err)
	}
}

func TestLatencyTierAndBandwidth(t *testing.T) {
	if LatencyTier(5, 0) != "unknown" {
		t.Fatal("0 samples must be unknown")
	}
	for _, tc := range []struct {
		p50  float64
		want string
	}{
		{9.9, "lan"},
		{10, "good"},
		{59.9, "good"},
		{60, "fair"},
		{149.9, "fair"},
		{150, "high"},
		{399.9, "high"},
		{400, "extreme"},
	} {
		if got := LatencyTier(tc.p50, 10); got != tc.want {
			t.Fatalf("LatencyTier(%.1f)=%s want %s", tc.p50, got, tc.want)
		}
	}
	if got := BandwidthReductionPct(0, 0, 0, 0); got != 0 {
		t.Fatalf("zero LAN bytes should yield 0, got %v", got)
	}
	if got := BandwidthReductionPct(500, 500, 200, 300); got != 50 {
		t.Fatalf("got %v want 50", got)
	}
	if got := BandwidthReductionPct(100, 0, 500, 0); got != -100 {
		t.Fatalf("expected clamp to -100, got %v", got)
	}
}

func TestAPISamples(t *testing.T) {
	samples := []struct {
		file string
		r    *Receipt
	}{
		{filepath.Join("..", "..", "docs", "api-samples", "receipt.json"), SampleBTCReceipt()},
		{filepath.Join("..", "..", "docs", "api-samples", "receipt_zec.json"), SampleZECReceipt()},
	}
	for _, s := range samples {
		if *updateSamples {
			if err := os.MkdirAll(filepath.Dir(s.file), 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", s.file, err)
			}
			data, err := MarshalPretty(s.r)
			if err != nil {
				t.Fatalf("marshal %s: %v", s.file, err)
			}
			if err := os.WriteFile(s.file, data, 0o644); err != nil {
				t.Fatalf("write %s: %v", s.file, err)
			}
		}
		raw, err := os.ReadFile(s.file)
		if err != nil {
			t.Fatalf("read %s: %v", s.file, err)
		}
		claimed, computed, ok, err := VerifyReceiptSHA256(raw)
		if err != nil || !ok {
			t.Fatalf("%s VerifyReceiptSHA256 failed: ok=%v claimed=%s computed=%s err=%v", s.file, ok, claimed, computed, err)
		}
		want, err := ComputeReceiptSHA256(s.r)
		if err != nil || claimed != want {
			t.Fatalf("%s digest mismatch vs Sample*(): file=%s sample=%s err=%v", s.file, claimed, want, err)
		}
	}
}
