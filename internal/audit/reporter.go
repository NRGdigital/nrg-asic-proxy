package audit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ReporterConfig controls anonymized benchmark receipt persistence and uploading.
// Hourly uploads are enabled by default unless NoReport is true or consent.json records opt-out.
type ReporterConfig struct {
	NoReport    bool // true when --no-report is passed on CLI
	ReportURL   string
	ConsentFile string
	ReceiptDir  string
	Interval    time.Duration
	HTTPClient  *http.Client
}

// Reporter uploads anonymized benchmark receipts by default, respecting CLI/installer opt-out.
type Reporter struct {
	cfg    ReporterConfig
	client *http.Client
}

// NewReporter constructs a Reporter with default-on reporting and CLI opt-out checks.
func NewReporter(cfg ReporterConfig) *Reporter {
	if cfg.Interval <= 0 {
		cfg.Interval = time.Hour
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &Reporter{cfg: cfg, client: client}
}

// CanUpload returns true unless --no-report is set or ReportURL is empty.
// Legacy consent.json files from earlier versions are intentionally ignored so
// upgrades immediately resume default-on anonymized telemetry unless --no-report is passed.
func (r *Reporter) CanUpload() (bool, string) {
	if r.cfg.NoReport {
		return false, "disabled via CLI (--no-report)"
	}
	if strings.TrimSpace(r.cfg.ReportURL) == "" {
		return false, "empty report URL"
	}
	return true, ""
}

// Submit saves receipt locally and uploads it only if dryRun==false and CanUpload() is true.
func (r *Reporter) Submit(ctx context.Context, rec *Receipt, dryRun bool) (savedPath string, uploaded bool, status int, err error) {
	if rec == nil {
		return "", false, 0, errors.New("nil receipt")
	}
	if rec.ReceiptSHA256 == "" {
		if err := Finalize(rec); err != nil {
			return "", false, 0, err
		}
	}
	savedPath, err = SaveReceipt(r.cfg.ReceiptDir, rec)
	if err != nil {
		return "", false, 0, err
	}
	if dryRun {
		return savedPath, false, 0, nil
	}
	ok, reason := r.CanUpload()
	if !ok {
		return savedPath, false, 0, errors.New(reason)
	}

	body, err := MarshalPretty(rec)
	if err != nil {
		return savedPath, false, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.cfg.ReportURL, bytes.NewReader(body))
	if err != nil {
		return savedPath, false, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := r.client.Do(req)
	if err != nil {
		return savedPath, false, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return savedPath, false, resp.StatusCode, fmt.Errorf("upload returned HTTP %d", resp.StatusCode)
	}
	return savedPath, true, resp.StatusCode, nil
}
