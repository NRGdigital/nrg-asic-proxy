package transport

import (
	"bytes"
	"encoding/hex"
	"math"
	"testing"
)

func TestBlock125552GoldenHeader(t *testing.T) {
	prev, err := HashFromDisplayHex("00000000000008a3a41b85b8b29ad444def299fee21793cd8b9e567eab02cd81")
	if err != nil {
		t.Fatalf("prev: %v", err)
	}
	merkle, err := HashFromDisplayHex("2b12fcf1b09288fcaff797d71e950e71ae42b91e8bdb2304758dfcffc2b620e3")
	if err != nil {
		t.Fatalf("merkle: %v", err)
	}
	hdr := BuildBTCHeader(1, prev, merkle, 1305998791, 0x1a44b9f2, 2504433986)
	digest := DoubleSHA256(hdr[:])
	const wantDisplay = "00000000000000001e8d6829a8a21adc5d38d0a473b144b6765798e61f98bd1d"
	if got := HashToDisplayHex(digest); got != wantDisplay {
		t.Fatalf("hash mismatch: got %s want %s", got, wantDisplay)
	}
	if !HashMeetsTarget(digest, BitsToTarget(0x1a44b9f2)) {
		t.Fatal("expected block 125552 hash to meet its nBits target")
	}
	if HashMeetsTarget(digest, DifficultyToTarget(1e30)) {
		t.Fatal("expected block 125552 hash to fail diff 1e30 target")
	}

	const wantStratum = "ab02cd818b9e567ee21793cddef299feb29ad444a41b85b8000008a300000000"
	gotStratum := PrevHashToStratum(prev)
	if gotStratum != wantStratum {
		t.Fatalf("PrevHashToStratum: got %s want %s", gotStratum, wantStratum)
	}
	roundTrip, err := PrevHashFromStratum(gotStratum)
	if err != nil || roundTrip != prev {
		t.Fatalf("PrevHashFromStratum round-trip failed: err=%v got=%x want=%x", err, roundTrip, prev)
	}
}

func TestBlock100000GoldenMerkle(t *testing.T) {
	rawTxids := []string{
		"8c14f0db3df150123e6f3dbbf30f8b955a8249b62ac1d1ff16284aefa3d06d87",
		"fff2525b8931402dd09222c50775608f75787bd2b87e56995a7bdd30f79702c4",
		"6359f0868171b1d194cbee1af2f16ea598ae8fad666d9b012c8ed2b79a236ec4",
		"e9a66845e05d5abc0ad04ec80f774a7e585c6e8db975962d069a522137b80c1d",
	}
	txids := make([][32]byte, len(rawTxids))
	for i, s := range rawTxids {
		h, err := HashFromDisplayHex(s)
		if err != nil {
			t.Fatalf("txid[%d]: %v", i, err)
		}
		txids[i] = h
	}
	const wantRoot = "f3e94742aca4b5ef85488dc37c06c3282295ffec960994b2c0d5ac2a25a95766"
	if got := HashToDisplayHex(MerkleRootFromTxids(txids)); got != wantRoot {
		t.Fatalf("MerkleRootFromTxids: got %s want %s", got, wantRoot)
	}
	path := MerklePathForFirst(txids)
	if got := HashToDisplayHex(MerkleRootFromPath(txids[0], path)); got != wantRoot {
		t.Fatalf("MerkleRootFromPath: got %s want %s", got, wantRoot)
	}
}

func TestDifficultyTargetConversion(t *testing.T) {
	if got := TargetToDifficulty(BitsToTarget(0x1d00ffff)); math.Abs(got-1.0) > 1e-9 {
		t.Fatalf("BitsToTarget(0x1d00ffff) diff: got %.12f want 1", got)
	}
	if got := TargetToDifficulty(DifficultyToTarget(1)); math.Abs(got-1.0) > 1e-9 {
		t.Fatalf("DifficultyToTarget(1) round-trip: got %.12f want 1", got)
	}
}

func TestApplyVersionRolling(t *testing.T) {
	tests := []struct {
		name      string
		jobVer    uint32
		submitted uint32
		mask      uint32
		want      uint32
		wantErr   bool
	}{
		{"masked bits", 0x20000000, 0x00002000, 0x1fffe000, 0x20002000, false},
		{"full version", 0x20000000, 0x20002000, 0x1fffe000, 0x20002000, false},
		{"outside mask", 0x20000000, 0x40000000, 0x1fffe000, 0, true},
		{"mask zero matching", 0x20000000, 0x20000000, 0, 0x20000000, false},
		{"mask zero unchanged", 0x20000000, 0, 0, 0x20000000, false},
		{"mask zero mismatch", 0x20000000, 0x20002000, 0, 0, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ApplyVersionRolling(tc.jobVer, tc.submitted, tc.mask)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got 0x%08x", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got 0x%08x want 0x%08x", got, tc.want)
			}
		})
	}
}

func TestSV1NotifyAndValidateBTCShare(t *testing.T) {
	var prev, sib [32]byte
	prev[0] = 0x11
	sib[0] = 0x22
	j := &BTCJob{
		Version:        0x20000000,
		PrevHash:       prev,
		CoinbasePrefix: []byte{0x01, 0x02},
		CoinbaseSuffix: []byte{0x03, 0x04},
		MerklePath:     [][32]byte{sib},
		NBits:          0x1d00ffff,
		NTime:          0x65000000,
	}
	params := SV1Notify("job1", j, true)
	if len(params) != 9 {
		t.Fatalf("SV1Notify len=%d want 9", len(params))
	}
	if params[5] != "20000000" || params[6] != "1d00ffff" || params[7] != "65000000" || params[8] != true {
		t.Fatalf("unexpected notify fields: %#v", params)
	}
	branch, ok := params[4].([]string)
	if !ok || len(branch) != 1 || branch[0] != hex.EncodeToString(sib[:]) {
		t.Fatalf("unexpected merkle branch: %#v", params[4])
	}

	en1 := []byte{0xaa, 0xbb, 0xcc, 0xdd}
	en2 := []byte{0x01, 0x02, 0x03, 0x04}
	share := Share{
		JobID:      "job1",
		Extranonce: en2,
		Nonce:      42,
		NTime:      0x65000010,
		Version:    0x20002000,
	}
	got, err := ValidateBTCShare(j, en1, share)
	if err != nil {
		t.Fatalf("ValidateBTCShare: %v", err)
	}
	cb := bytes.Join([][]byte{j.CoinbasePrefix, en1, en2, j.CoinbaseSuffix}, nil)
	wantRoot := MerkleRootFromPath(DoubleSHA256(cb), j.MerklePath)
	wantHdr := BuildBTCHeader(share.Version, j.PrevHash, wantRoot, share.NTime, j.NBits, share.Nonce)
	want := DoubleSHA256(wantHdr[:])
	if got != want {
		t.Fatalf("digest mismatch: got %x want %x", got, want)
	}
}
