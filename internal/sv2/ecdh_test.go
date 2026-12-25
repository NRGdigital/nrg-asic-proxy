package sv2

import (
	"encoding/csv"
	"encoding/hex"
	"os"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ellswift"
)

// BIP-324 publishes both the raw point's x coordinate and the tagged hash.
// SV2 §4.4.2 feeds the latter to MixKey for both ee and es.
func TestNoise_V2EcdhVsEllswiftECDHXOnly(t *testing.T) {
	f, err := os.Open("testdata/sri/ecdh.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	reader := csv.NewReader(f)
	reader.FieldsPerRecord = 7
	rows, err := reader.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 8 {
		t.Fatal("expected a header and all seven BIP-324 vectors")
	}
	for _, row := range rows[1:] {
		t.Run(row[0], func(t *testing.T) {
			field := func(col, size int) []byte {
				t.Helper()
				b, err := hex.DecodeString(row[col])
				if err != nil || len(b) != size {
					t.Fatalf("invalid %s", rows[0][col])
				}
				return b
			}
			priv, _ := btcec.PrivKeyFromBytes(field(1, 32))
			local, remote := [64]byte(field(2, 64)), [64]byte(field(3, 64))
			initiating := row[4] == "1"
			wantX, wantSecret := [32]byte(field(5, 32)), [32]byte(field(6, 32))

			x, err := ellswift.EllswiftECDHXOnly(remote, priv)
			if err != nil || x != wantX {
				t.Fatalf("EllswiftECDHXOnly = %x, %v, want mid_x_shared %x", x, err, wantX)
			}
			tagged, err := ellswift.V2Ecdh(priv, remote, local, initiating)
			if err != nil {
				t.Fatal(err)
			}
			if *tagged != wantSecret || *tagged == x {
				t.Fatalf("V2Ecdh = %x, want mid_shared_secret %x", tagged[:], wantSecret)
			}
			got, err := sharedSecret(priv, remote, local, initiating)
			if err != nil || got != wantSecret {
				t.Fatalf("SV2 ECDH = %x, %v, want %x", got, err, wantSecret)
			}
		})
	}
}
