package audit

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const proxyInstanceIDFilename = "proxy_instance_id"

// NewRandomUUIDv4 generates a lowercase RFC 4122 version 4 UUID using crypto/rand.
func NewRandomUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// HashPrefix12 returns the first 12 lowercase hex characters of SHA-256(trimmed raw).
// Returns "" when raw is empty or whitespace.
func HashPrefix12(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

// LoadOrCreateProxyHashPrefix reads or atomically initializes dataDir/proxy_instance_id
// and returns its 12-char lowercase hex SHA-256 prefix. The raw UUID never leaves the host.
func LoadOrCreateProxyHashPrefix(dataDir string) (string, error) {
	dir := strings.TrimSpace(dataDir)
	if dir == "" {
		id, err := NewRandomUUIDv4()
		if err != nil {
			return "", err
		}
		return HashPrefix12(id), nil
	}
	path := filepath.Join(dir, proxyInstanceIDFilename)
	if raw, err := os.ReadFile(path); err == nil {
		id := strings.TrimSpace(string(raw))
		if len(id) >= 16 {
			return HashPrefix12(id), nil
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	id, err := NewRandomUUIDv4()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("create data dir %s: %w", dir, err)
	}
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(id+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("write %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("rename %s: %w", path, err)
	}
	return HashPrefix12(id), nil
}

// ExtractPayoutWallet extracts the payout wallet prefix before the first '.' in a miner login.
// Returns "" for empty or synthetic proxy bootstrap logins.
func ExtractPayoutWallet(workerLogin string) string {
	s := strings.TrimSpace(workerLogin)
	if s == "" || strings.EqualFold(s, "nrg.proxy") || strings.EqualFold(s, "nrg-asic-proxy") {
		return ""
	}
	wallet, _, _ := strings.Cut(s, ".")
	return strings.TrimSpace(wallet)
}
