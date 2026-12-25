package zec

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

const maxLine = 4 << 20

// ErrQueueFull indicates that a share was not queued. The caller can retry.
var ErrQueueFull = errors.New("ZIP-301 submit queue full")

var errUnsupportedVersion = errors.New("unsupported ZIP-301 version")

// readLine counts the LF in the frame size. A partial final line is never
// executable. Close the connection on error instead of draining unbounded data.
func readLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(line)+len(part) > maxLine {
			return nil, errors.New("ZIP-301 frame exceeds 4 MiB")
		}
		line = append(line, part...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == nil && !utf8.Valid(line) {
			return line, errors.New("invalid UTF-8")
		}
		return line, err
	}
}

// All callers use only JSON primitives or validated request IDs.
func request(id any, method string, params ...any) []byte {
	b, _ := json.Marshal(struct {
		ID     any    `json:"id"`
		Method string `json:"method"`
		Params []any  `json:"params"`
	}{id, method, params})
	return append(b, '\n')
}

func timeHex(v uint32) string {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return hex.EncodeToString(b[:])
}

// json.Unmarshal accepts null for strings, ints and booleans. Require a real
// value even for fields such as CLEAN_JOBS whose zero value is valid.
func decode(raw json.RawMessage, dest any) bool {
	return len(raw) > 0 && raw[0] != 'n' && json.Unmarshal(raw, dest) == nil
}

func decodeHex(raw json.RawMessage, dst []byte) bool {
	var s string
	if !decode(raw, &s) || len(s) != 2*len(dst) {
		return false
	}
	_, err := hex.Decode(dst, []byte(s))
	return err == nil
}

func parseTarget(params []json.RawMessage) (transport.Target, error) {
	var target transport.Target
	if len(params) != 1 || !decodeHex(params[0], target[:]) {
		return transport.Target{}, errors.New("invalid mining.set_target")
	}
	return target, nil
}

func parseNotify(p []json.RawMessage) (transport.Job, error) {
	z := new(transport.ZECJob)
	j := transport.Job{Coin: transport.CoinZEC, ZEC: z, ReceivedAt: time.Now()}
	var ver, tm, bits [4]byte
	if len(p) != 8 || !decode(p[0], &j.ID) || j.ID == "" || !decodeHex(p[1], ver[:]) ||
		!decodeHex(p[2], z.PrevHash[:]) || !decodeHex(p[3], z.MerkleRoot[:]) ||
		!decodeHex(p[4], z.BlockCommitments[:]) || !decodeHex(p[5], tm[:]) ||
		!decodeHex(p[6], bits[:]) || !decode(p[7], &j.Clean) {
		return transport.Job{}, errors.New("invalid mining.notify")
	}
	z.Version = binary.LittleEndian.Uint32(ver[:])
	if z.Version != 4 {
		return transport.Job{}, errUnsupportedVersion
	}
	z.Time = binary.LittleEndian.Uint32(tm[:])
	z.Bits = binary.LittleEndian.Uint32(bits[:])
	return j, nil
}
