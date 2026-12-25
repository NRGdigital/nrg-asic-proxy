package transport

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	// ZECHeaderLen is the serialized Zcash Equihash (200,9) block header length excluding solution.
	ZECHeaderLen = 140
	// EquihashSolutionLen is the raw Equihash (200,9) solution byte length without compactSize prefix.
	EquihashSolutionLen = 1344
)

// EquihashCompactPrefix is Bitcoin/Zcash compactSize encoding of 1344 (0xfd, 0x40, 0x05).
var EquihashCompactPrefix = []byte{0xfd, 0x40, 0x05}

// ValidateNonce1Hex validates a ZIP-301 NONCE_1 hex string: even length and decoded
// byte length strictly less than 32 (max 62 hex chars). Empty string is allowed (length 0).
func ValidateNonce1Hex(s string) ([]byte, error) {
	clean := strings.TrimSpace(s)
	if clean == "" {
		return []byte{}, nil
	}
	if len(clean)%2 != 0 {
		return nil, fmt.Errorf("NONCE_1 hex must have even length, got %d", len(clean))
	}
	b, err := hex.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("invalid NONCE_1 hex: %w", err)
	}
	if len(b) >= 32 {
		return nil, fmt.Errorf("NONCE_1 must be < 32 bytes, got %d", len(b))
	}
	return b, nil
}

// Nonce2Size returns the ZIP-301 complement length (32 - len(nonce1)).
func Nonce2Size(nonce1 []byte) int {
	return 32 - len(nonce1)
}

// ZECNonce concatenates NONCE_1 and NONCE_2 into the 32-byte Equihash header nonce.
func ZECNonce(nonce1, nonce2 []byte) ([32]byte, error) {
	var out [32]byte
	if len(nonce1)+len(nonce2) != 32 {
		return out, fmt.Errorf("len(nonce1)+len(nonce2) must equal 32, got %d+%d", len(nonce1), len(nonce2))
	}
	copy(out[:len(nonce1)], nonce1)
	copy(out[len(nonce1):], nonce2)
	return out, nil
}

// BuildZECHeader serializes a 140-byte Zcash block header:
// version (0..4 LE) | prev (4..36) | merkle (36..68) | commitments (68..100) |
// time (100..104 LE) | bits (104..108 LE) | nonce (108..140).
func BuildZECHeader(j *ZECJob, nonce [32]byte) [ZECHeaderLen]byte {
	var hdr [ZECHeaderLen]byte
	binary.LittleEndian.PutUint32(hdr[0:4], j.Version)
	copy(hdr[4:36], j.PrevHash[:])
	copy(hdr[36:68], j.MerkleRoot[:])
	copy(hdr[68:100], j.BlockCommitments[:])
	binary.LittleEndian.PutUint32(hdr[100:104], j.Time)
	binary.LittleEndian.PutUint32(hdr[104:108], j.Bits)
	copy(hdr[108:140], nonce[:])
	return hdr
}

// EncodeEquihashSolution prefixes a raw 1344-byte Equihash solution with compactSize fd4005.
func EncodeEquihashSolution(sol []byte) ([]byte, error) {
	if len(sol) != EquihashSolutionLen {
		return nil, fmt.Errorf("expected %d-byte Equihash solution, got %d", EquihashSolutionLen, len(sol))
	}
	out := make([]byte, len(EquihashCompactPrefix)+EquihashSolutionLen)
	copy(out[:3], EquihashCompactPrefix)
	copy(out[3:], sol)
	return out, nil
}

// DecodeEquihashSolutionHex validates a 2694-char hex string prefixed with "fd4005"
// and returns the raw 1344-byte Equihash solution.
func DecodeEquihashSolutionHex(s string) ([]byte, error) {
	clean := strings.TrimSpace(s)
	wantChars := (len(EquihashCompactPrefix) + EquihashSolutionLen) * 2
	if len(clean) != wantChars {
		return nil, fmt.Errorf("expected %d hex chars for ZIP-301 solution, got %d", wantChars, len(clean))
	}
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("invalid solution hex: %w", err)
	}
	if !bytes.Equal(raw[:3], EquihashCompactPrefix) {
		return nil, errors.New("solution missing fd4005 compactSize prefix")
	}
	sol := make([]byte, EquihashSolutionLen)
	copy(sol, raw[3:])
	return sol, nil
}

// ZECShareHash computes DoubleSHA256(header || fd4005 || sol) in raw digest order.
func ZECShareHash(header [ZECHeaderLen]byte, sol []byte) [32]byte {
	buf := make([]byte, 0, ZECHeaderLen+len(EquihashCompactPrefix)+len(sol))
	buf = append(buf, header[:]...)
	buf = append(buf, EquihashCompactPrefix...)
	buf = append(buf, sol...)
	return DoubleSHA256(buf)
}

// ZIP301Notify builds the 8-element ZIP-301 mining.notify params array.
// Per ZIP-301, every field is hex of header-order (little-endian) bytes — so
// version, time, and bits are encoded as 4 LE bytes rather than big-endian %08x.
func ZIP301Notify(jobID string, j *ZECJob, clean bool) []any {
	var ver, tm, bits [4]byte
	binary.LittleEndian.PutUint32(ver[:], j.Version)
	binary.LittleEndian.PutUint32(tm[:], j.Time)
	binary.LittleEndian.PutUint32(bits[:], j.Bits)
	return []any{
		jobID,
		hex.EncodeToString(ver[:]),
		hex.EncodeToString(j.PrevHash[:]),
		hex.EncodeToString(j.MerkleRoot[:]),
		hex.EncodeToString(j.BlockCommitments[:]),
		hex.EncodeToString(tm[:]),
		hex.EncodeToString(bits[:]),
		clean,
	}
}
