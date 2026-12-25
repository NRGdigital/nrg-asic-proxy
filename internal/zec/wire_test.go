package zec

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

func TestWireLineBoundaries(t *testing.T) {
	const limit = 4 << 20
	frame := strings.Repeat("x", limit-1) + "\n"
	r := bufio.NewReader(strings.NewReader(frame + "{}\n"))
	for _, want := range []string{frame, "{}\n"} {
		got, err := readLine(r)
		if err != nil || string(got) != want {
			t.Fatalf("read %d bytes, want %d: %v", len(got), len(want), err)
		}
	}
	for _, bad := range []string{"x" + frame, "{}", "\xff\n"} {
		if _, err := readLine(bufio.NewReader(strings.NewReader(bad))); err == nil {
			t.Errorf("accepted malformed frame of length %d", len(bad))
		}
	}
}

func TestWireNotifyHeaderAndSolution(t *testing.T) {
	const prev = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	const merkle = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
	const reserved = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
	const params = `["job","04000000","` + prev + `","` + merkle + `","` + reserved + `","78563412","ffff071f",true]`
	var p []json.RawMessage
	if err := json.Unmarshal([]byte(params), &p); err != nil {
		t.Fatal(err)
	}
	job, err := parseNotify(p)
	if err != nil || job.ID != "job" || job.Coin != transport.CoinZEC || !job.Clean || job.ReceivedAt.IsZero() {
		t.Fatalf("notify: %+v, %v", job, err)
	}
	z := job.ZEC
	if z.Version != 4 || z.Time != 0x12345678 || z.Bits != 0x1f07ffff || timeHex(z.Time) != "78563412" {
		t.Fatalf("wrong LE fields: %+v", z)
	}
	if b, err := json.Marshal(transport.ZIP301Notify(job.ID, z, job.Clean)); err != nil || string(b) != params {
		t.Fatalf("notify re-encoded as %s, %v", b, err)
	}

	nonce, err := transport.ZECNonce([]byte{0xca, 0xfe}, bytes.Repeat([]byte{0xab}, 30))
	if err != nil {
		t.Fatal(err)
	}
	header := transport.BuildZECHeader(z, nonce)
	want := "04000000" + prev + merkle + reserved + "78563412ffff071fcafe" + strings.Repeat("ab", 30)
	if len(header) != 140 || hex.EncodeToString(header[:]) != want {
		t.Fatalf("incorrect header: %x", header)
	}
	raw := bytes.Repeat([]byte{0x55, 0xaa}, 672)
	wire, err := transport.EncodeEquihashSolution(raw)
	if err != nil || hex.EncodeToString(wire) != "fd4005"+strings.Repeat("55aa", 672) {
		t.Fatalf("solution encoding failed: %v", err)
	}
	sol, err := transport.DecodeEquihashSolutionHex(hex.EncodeToString(wire))
	if err != nil || len(sol) != 1344 || !bytes.Equal(sol, raw) {
		t.Fatalf("solution decoding failed: %v", err)
	}
	first := sha256.Sum256(append(header[:], wire...))
	if transport.ZECShareHash(header, sol) != sha256.Sum256(first[:]) {
		t.Fatal("incorrect share digest")
	}
	if _, err := transport.EncodeEquihashSolution(raw[:1343]); err == nil {
		t.Error("encoded short solution")
	}
	for _, prefix := range []string{"", "fd0540", "fd40zz", "fe40050000"} {
		if _, err := transport.DecodeEquihashSolutionHex(prefix + hex.EncodeToString(raw)); err == nil {
			t.Errorf("accepted solution prefix %q", prefix)
		}
	}
}

func TestWireStrictParams(t *testing.T) {
	var target transport.Target
	target[0], target[31] = 0x01, 0xfe
	encoded := json.RawMessage(`"` + hex.EncodeToString(target[:]) + `"`)
	if got, err := parseTarget([]json.RawMessage{encoded}); err != nil || got != target {
		t.Fatalf("big-endian target: %x, %v", got, err)
	}
	for _, bad := range [][]json.RawMessage{nil, {encoded, encoded}, {[]byte("null")}, {[]byte(`"ff"`)}} {
		if _, err := parseTarget(bad); err == nil {
			t.Errorf("accepted malformed target: %s", bad)
		}
	}
	p := []json.RawMessage{[]byte(`"id"`), []byte(`"04000000"`), encoded, encoded, encoded, []byte(`"00000000"`), []byte(`"00000000"`), []byte("false")}
	if _, err := parseNotify(p[:7]); err == nil {
		t.Error("accepted missing clean_jobs")
	}
	for i, invalid := range []string{`""`, `"05000000"`, `"ab"`, "null", "false", `"ffffffff00"`, `"ggffffff"`, "null"} {
		bad := append([]json.RawMessage(nil), p...)
		bad[i] = []byte(invalid)
		if _, err := parseNotify(bad); err == nil {
			t.Errorf("accepted malformed notify parameter %d: %s", i, invalid)
		}
	}
}
