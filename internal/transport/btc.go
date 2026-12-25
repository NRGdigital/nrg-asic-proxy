package transport

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"
)

// btcDiff1Target is the standard Bitcoin difficulty-1 target (bits 0x1d00ffff).
var btcDiff1Target = func() *big.Int {
	v, ok := new(big.Int).SetString("00000000ffff0000000000000000000000000000000000000000000000000000", 16)
	if !ok {
		panic("invalid btcDiff1Target")
	}
	return v
}()

var btcDiff1Float = new(big.Float).SetPrec(256).SetInt(btcDiff1Target)

// DoubleSHA256 returns SHA-256(SHA-256(b)) in raw digest order.
func DoubleSHA256(b []byte) [32]byte {
	first := sha256.Sum256(b)
	return sha256.Sum256(first[:])
}

// ReverseBytes returns a newly allocated byte slice in reversed order.
func ReverseBytes(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[len(b)-1-i]
	}
	return out
}

// HashFromDisplayHex converts a big-endian RPC/explorer 32-byte hex string into
// internal header byte order (reversed).
func HashFromDisplayHex(s string) ([32]byte, error) {
	var out [32]byte
	clean := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X")
	if len(clean) != 64 {
		return out, fmt.Errorf("expected 64 hex chars, got %d", len(clean))
	}
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return out, err
	}
	for i := 0; i < 32; i++ {
		out[i] = raw[31-i]
	}
	return out, nil
}

// HashToDisplayHex converts a 32-byte internal-order hash into RPC/explorer display hex.
func HashToDisplayHex(h [32]byte) string {
	return hex.EncodeToString(ReverseBytes(h[:]))
}

// PrevHashToStratum encodes a 32-byte internal-order prevhash using Stratum V1's
// per-4-byte-word byte-swapping convention.
func PrevHashToStratum(prev [32]byte) string {
	var out [32]byte
	for i := 0; i < 32; i += 4 {
		out[i] = prev[i+3]
		out[i+1] = prev[i+2]
		out[i+2] = prev[i+1]
		out[i+3] = prev[i]
	}
	return hex.EncodeToString(out[:])
}

// PrevHashFromStratum decodes a 64-hex Stratum V1 prevhash into internal byte order.
func PrevHashFromStratum(s string) ([32]byte, error) {
	var out [32]byte
	clean := strings.TrimSpace(s)
	if len(clean) != 64 {
		return out, fmt.Errorf("expected 64 hex chars, got %d", len(clean))
	}
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return out, err
	}
	for i := 0; i < 32; i += 4 {
		out[i] = raw[i+3]
		out[i+1] = raw[i+2]
		out[i+2] = raw[i+1]
		out[i+3] = raw[i]
	}
	return out, nil
}

// BuildCoinbase concatenates prefix || extranoncePrefix || extranonce || suffix.
func BuildCoinbase(prefix, extranoncePrefix, extranonce, suffix []byte) []byte {
	out := make([]byte, 0, len(prefix)+len(extranoncePrefix)+len(extranonce)+len(suffix))
	out = append(out, prefix...)
	out = append(out, extranoncePrefix...)
	out = append(out, extranonce...)
	out = append(out, suffix...)
	return out
}

// MerkleRootFromTxids computes the Bitcoin merkle root from internal-order txids,
// duplicating the last element on odd levels.
func MerkleRootFromTxids(txids [][32]byte) [32]byte {
	if len(txids) == 0 {
		return [32]byte{}
	}
	level := make([][32]byte, len(txids))
	copy(level, txids)
	var pair [64]byte
	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		next := make([][32]byte, len(level)/2)
		for i := 0; i < len(level); i += 2 {
			copy(pair[:32], level[i][:])
			copy(pair[32:], level[i+1][:])
			next[i/2] = DoubleSHA256(pair[:])
		}
		level = next
	}
	return level[0]
}

// MerklePathForFirst returns the sibling branch needed to recompute the merkle root
// from index 0 (the coinbase transaction).
func MerklePathForFirst(txids [][32]byte) [][32]byte {
	if len(txids) <= 1 {
		return nil
	}
	level := make([][32]byte, len(txids))
	copy(level, txids)
	var path [][32]byte
	var pair [64]byte
	for len(level) > 1 {
		if len(level)%2 == 1 {
			level = append(level, level[len(level)-1])
		}
		path = append(path, level[1])
		next := make([][32]byte, len(level)/2)
		for i := 0; i < len(level); i += 2 {
			copy(pair[:32], level[i][:])
			copy(pair[32:], level[i+1][:])
			next[i/2] = DoubleSHA256(pair[:])
		}
		level = next
	}
	return path
}

// MerkleRootFromPath folds coinbaseTxid up through the Stratum merkle branch.
func MerkleRootFromPath(coinbaseTxid [32]byte, path [][32]byte) [32]byte {
	cur := coinbaseTxid
	var pair [64]byte
	for _, sibling := range path {
		copy(pair[:32], cur[:])
		copy(pair[32:], sibling[:])
		cur = DoubleSHA256(pair[:])
	}
	return cur
}

// BuildBTCHeader serializes an 80-byte Bitcoin block header with little-endian integer fields.
func BuildBTCHeader(version uint32, prev, merkle [32]byte, ntime, nbits, nonce uint32) [80]byte {
	var hdr [80]byte
	binary.LittleEndian.PutUint32(hdr[0:4], version)
	copy(hdr[4:36], prev[:])
	copy(hdr[36:68], merkle[:])
	binary.LittleEndian.PutUint32(hdr[68:72], ntime)
	binary.LittleEndian.PutUint32(hdr[72:76], nbits)
	binary.LittleEndian.PutUint32(hdr[76:80], nonce)
	return hdr
}

// BitsToTarget expands Bitcoin compact target encoding (nBits) into a big-endian Target.
func BitsToTarget(bits uint32) Target {
	var out Target
	exp := bits >> 24
	mant := bits & 0x007fffff
	if bits&0x00800000 != 0 || mant == 0 {
		return out
	}
	t := big.NewInt(int64(mant))
	if exp <= 3 {
		t.Rsh(t, 8*uint(3-exp))
	} else {
		t.Lsh(t, 8*uint(exp-3))
	}
	t.FillBytes(out[:])
	return out
}

// DifficultyToTarget converts a positive BTC difficulty into a big-endian Target.
func DifficultyToTarget(diff float64) Target {
	var out Target
	if diff <= 0 || math.IsNaN(diff) || math.IsInf(diff, 0) {
		return out
	}
	tf := new(big.Float).SetPrec(256).Quo(btcDiff1Float, new(big.Float).SetPrec(256).SetFloat64(diff))
	ti, _ := tf.Int(nil)
	if ti == nil || ti.Sign() <= 0 {
		return out
	}
	if ti.BitLen() > 256 {
		for i := range out {
			out[i] = 0xff
		}
		return out
	}
	ti.FillBytes(out[:])
	return out
}

// TargetToDifficulty converts a big-endian Target into BTC difficulty.
func TargetToDifficulty(t Target) float64 {
	ti := new(big.Int).SetBytes(t[:])
	if ti.Sign() <= 0 {
		return 0
	}
	df := new(big.Float).SetPrec(256).Quo(btcDiff1Float, new(big.Float).SetPrec(256).SetInt(ti))
	d, _ := df.Float64()
	if math.IsNaN(d) || math.IsInf(d, 0) || d < 0 {
		return 0
	}
	return d
}

// HashMeetsTarget compares a raw DoubleSHA256 digest (little-endian integer) against a
// big-endian 256-bit Target.
func HashMeetsTarget(digest [32]byte, t Target) bool {
	rev := ReverseBytes(digest[:])
	return bytes.Compare(rev, t[:]) <= 0
}

// ApplyVersionRolling normalizes either BIP-320 masked version bits or a full 32-bit
// version submission into the canonical 32-bit block version.
func ApplyVersionRolling(jobVersion, submitted, mask uint32) (uint32, error) {
	if mask == 0 {
		if submitted == 0 || submitted == jobVersion {
			return jobVersion, nil
		}
		return 0, errors.New("version rolling not negotiated")
	}
	if submitted&^mask == 0 {
		return (jobVersion &^ mask) | (submitted & mask), nil
	}
	if (submitted^jobVersion)&^mask == 0 {
		return submitted, nil
	}
	return 0, errors.New("version bits outside negotiated mask")
}

// SV1Notify builds the standard 9-element Stratum V1 mining.notify params array.
func SV1Notify(jobID string, j *BTCJob, clean bool) []any {
	branch := make([]string, len(j.MerklePath))
	for i, h := range j.MerklePath {
		branch[i] = hex.EncodeToString(h[:])
	}
	return []any{
		jobID,
		PrevHashToStratum(j.PrevHash),
		hex.EncodeToString(j.CoinbasePrefix),
		hex.EncodeToString(j.CoinbaseSuffix),
		branch,
		fmt.Sprintf("%08x", j.Version),
		fmt.Sprintf("%08x", j.NBits),
		fmt.Sprintf("%08x", j.NTime),
		clean,
	}
}

// ValidateBTCShare assembles the coinbase, merkle root, and 80-byte header for s and
// returns the raw DoubleSHA256 block digest.
func ValidateBTCShare(j *BTCJob, extranoncePrefix []byte, s Share) ([32]byte, error) {
	if j == nil {
		return [32]byte{}, errors.New("nil BTC job")
	}
	cb := BuildCoinbase(j.CoinbasePrefix, extranoncePrefix, s.Extranonce, j.CoinbaseSuffix)
	txid := DoubleSHA256(cb)
	root := MerkleRootFromPath(txid, j.MerklePath)
	hdr := BuildBTCHeader(s.Version, j.PrevHash, root, s.NTime, j.NBits, s.Nonce)
	return DoubleSHA256(hdr[:]), nil
}
