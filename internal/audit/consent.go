package audit

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// ConsentVersion is bumped whenever the telemetry disclosure or schema scope changes.
	ConsentVersion = 1
	// ConsentScope identifies the anonymized benchmark reporting scope.
	ConsentScope = "anonymized_benchmarks"
)

// Consent records persistent operator telemetry preference in consent.json.
// Missing consent.json means hourly anonymized benchmark reporting is enabled by default;
// OptedOut=true persists an explicit CLI or installer opt-out across restarts.
type Consent struct {
	Version   int    `json:"version"`
	OptedOut  bool   `json:"opted_out"`
	UpdatedAt int64  `json:"updated_at,omitempty"`
	GrantedAt int64  `json:"granted_at,omitempty"`
	RevokedAt int64  `json:"revoked_at,omitempty"`
	Scope     string `json:"scope"`
	ReportURL string `json:"report_url,omitempty"`
}

// IsOptedOut reports whether c records an explicit persistent opt-out.
func (c *Consent) IsOptedOut() bool {
	return c != nil && c.OptedOut
}

// Valid reports whether c authorizes uploads to reportURL under the current ConsentVersion.
func (c *Consent) Valid(reportURL string) bool {
	if c == nil || c.OptedOut {
		return false
	}
	wantURL := strings.TrimRight(strings.TrimSpace(reportURL), "/")
	gotURL := strings.TrimRight(strings.TrimSpace(c.ReportURL), "/")
	return c.Version == ConsentVersion &&
		c.Scope == ConsentScope &&
		c.GrantedAt > 0 &&
		wantURL != "" &&
		gotURL == wantURL
}

// IsTelemetryOptedOut reads consent.json and returns true when opted out.
// Missing files return (false, nil) because anonymized telemetry is enabled by default.
// Read/parse errors fail closed and return (true, err).
func IsTelemetryOptedOut(path string) (bool, error) {
	if strings.TrimSpace(path) == "" {
		return false, nil
	}
	c, err := LoadConsent(path)
	if err != nil {
		return true, err
	}
	if c == nil {
		return false, nil
	}
	return c.OptedOut, nil
}

// LoadConsent reads consent.json from path. Missing files return (nil, nil).
func LoadConsent(path string) (*Consent, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var c Consent
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// SaveConsent writes consent.json atomically with mode 0600.
func SaveConsent(path string, c *Consent) error {
	if c == nil {
		return errors.New("nil consent")
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	data, err := MarshalPretty(c)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// SaveOptOut persists an explicit telemetry opt-out record to path atomically with mode 0600.
func SaveOptOut(path, reportURL string) error {
	now := time.Now().UTC().Unix()
	return SaveConsent(path, &Consent{
		Version:   ConsentVersion,
		OptedOut:  true,
		UpdatedAt: now,
		RevokedAt: now,
		Scope:     ConsentScope,
		ReportURL: strings.TrimSpace(reportURL),
	})
}

// ClearOptOut removes consent.json if present, restoring default-on anonymized telemetry.
func ClearOptOut(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// RevokeConsent removes consent.json if present.
func RevokeConsent(path string) error {
	return ClearOptOut(path)
}
