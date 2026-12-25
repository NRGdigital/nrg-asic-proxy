package transport

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

func TestValidateNonce1Hex(t *testing.T) {
	for n := 0; n <= 31; n++ {
		h := strings.Repeat("ab", n)
		got, err := ValidateNonce1Hex(h)
		if err != nil {
			t.Fatalf("len %d unexpected error: %v", n, err)
		}
		if len(got) != n || Nonce2Size(got) != 32-n {
			t.Fatalf("len %d mismatch: got=%d n2=%d", n, len(got), Nonce2Size(got))
		}
	}
	for _, bad := range []string{
		strings.Repeat("ab", 32), // 32 bytes invalid
		"abc",                    // odd hex
		"zz",                     // non-hex
	} {
		if _, err := ValidateNonce1Hex(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestZECNonceAndHeaderOffsets(t *testing.T) {
	n1 := []byte{0x01, 0x02, 0x03, 0x04}
	n2 := bytes.Repeat([]byte{0xee}, 28)
	nonce, err := ZECNonce(n1, n2)
	if err != nil {
		t.Fatalf("ZECNonce: %v", err)
	}
	if _, err := ZECNonce(n1, n2[:27]); err == nil {
		t.Fatal("expected error for short nonce2")
	}
	var prev, merkle, comm [32]byte
	prev[0], merkle[0], comm[0] = 0x10, 0x20, 0x30
	j := &ZECJob{
		Version:          0x00000004,
		PrevHash:         prev,
		MerkleRoot:       merkle,
		BlockCommitments: comm,
		Time:             0x65112233,
		Bits:             0x1c0ffff0,
	}
	hdr := BuildZECHeader(j, nonce)
	if len(hdr) != ZECHeaderLen {
		t.Fatalf("header len=%d", len(hdr))
	}
	if binary.LittleEndian.Uint32(hdr[0:4]) != j.Version {
		t.Fatal("version offset mismatch")
	}
	if binary.LittleEndian.Uint32(hdr[100:104]) != j.Time {
		t.Fatal("time offset mismatch")
	}
	if binary.LittleEndian.Uint32(hdr[104:108]) != j.Bits {
		t.Fatal("bits offset mismatch")
	}
	if !bytes.Equal(hdr[108:140], nonce[:]) {
		t.Fatal("nonce offset mismatch")
	}

	params := ZIP301Notify("zec1", j, true)
	if len(params) != 8 {
		t.Fatalf("ZIP301Notify len=%d want 8", len(params))
	}
	if params[1] != "04000000" || params[5] != "33221165" || params[6] != "f0ff0f1c" || params[7] != true {
		t.Fatalf("unexpected LE notify fields: %#v", params)
	}
}

func TestEquihashSolutionAndTarget(t *testing.T) {
	sol := bytes.Repeat([]byte{0x5a}, EquihashSolutionLen)
	enc, err := EncodeEquihashSolution(sol)
	if err != nil {
		t.Fatalf("EncodeEquihashSolution: %v", err)
	}
	if len(enc) != 1347 || !bytes.Equal(enc[:3], EquihashCompactPrefix) {
		t.Fatalf("unexpected encoded solution header len=%d", len(enc))
	}
	dec, err := DecodeEquihashSolutionHex(hex.EncodeToString(enc))
	if err != nil || !bytes.Equal(dec, sol) {
		t.Fatalf("DecodeEquihashSolutionHex round-trip failed: %v", err)
	}
	if _, err := EncodeEquihashSolution(sol[:100]); err == nil {
		t.Fatal("expected error for wrong length")
	}
	if _, err := DecodeEquihashSolutionHex("000000" + hex.EncodeToString(sol)); err == nil {
		t.Fatal("expected error for bad compactSize prefix")
	}

	var hdr [ZECHeaderLen]byte
	digest := ZECShareHash(hdr, sol)
	var allFF, allZero Target
	for i := range allFF {
		allFF[i] = 0xff
	}
	if !HashMeetsTarget(digest, allFF) {
		t.Fatal("expected digest to meet all-FF target")
	}
	if HashMeetsTarget(digest, allZero) {
		t.Fatal("expected digest to fail all-zero target")
	}
}
