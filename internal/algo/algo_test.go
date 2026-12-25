package algo

import (
	"math"
	"math/big"
	"testing"

	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

func TestAlgoProfilesAndFormatting(t *testing.T) {
	btc := ForCoin(transport.CoinBTC)
	zec := ForCoin(transport.CoinZEC)
	if btc.ID != IDSHA256d || zec.ID != IDEquihash2009 {
		t.Fatalf("unexpected profiles: btc=%s zec=%s", btc.ID, zec.ID)
	}
	if got := FormatRate(btc, 4.05e12); got != "4.05 TH/s" {
		t.Fatalf("BTC FormatRate=%q want %q", got, "4.05 TH/s")
	}
	if got := FormatRate(zec, 840000); got != "840.00 kSol/s" {
		t.Fatalf("ZEC FormatRate=%q want %q", got, "840.00 kSol/s")
	}
	if got := FormatJoulesPerTH(140, 4e12); got != "35.00 J/TH" {
		t.Fatalf("FormatJoulesPerTH=%q want %q", got, "35.00 J/TH")
	}

	work := DifficultyToWork(btc, 1, 1)
	want := big.NewInt(4295032833)
	if work.Cmp(want) != 0 {
		t.Fatalf("DifficultyToWork(sha256d, 1)=%s want %s", work, want)
	}

	diff, _, err := TargetToDifficultyAndWork(btc, btc.Diff1Hex)
	if err != nil || math.Abs(diff-1.0) > 1e-9 {
		t.Fatalf("TargetToDifficultyAndWork(diff1): diff=%v err=%v", diff, err)
	}
}
