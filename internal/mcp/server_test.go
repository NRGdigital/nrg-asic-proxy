package mcp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NRGdigital/nrg-asic-proxy/internal/audit"
	"github.com/NRGdigital/nrg-asic-proxy/internal/config"
	"github.com/NRGdigital/nrg-asic-proxy/internal/mcp"
)

func TestMCPInitializeListAndCall(t *testing.T) {
	srv := mcp.NewServer(mcp.Config{
		Version: "0.1.0-dev",
		Snapshots: func() []audit.LiveSnapshot {
			return []audit.LiveSnapshot{{RouteID: "btc", Coin: "BTC", Workers: []audit.WorkerStats{{Worker: "w1"}}}}
		},
		Routes: func() []config.RouteConfig {
			return []config.RouteConfig{{ID: "btc", Coin: "BTC"}}
		},
		Submit: func(_ context.Context, dryRun bool) (map[string]any, error) {
			return map[string]any{"dry_run": dryRun, "saved": true}, nil
		},
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// initialize
	res, err := http.Post(ts.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("initialize: %v %+v", err, res)
	}
	_ = res.Body.Close()

	// tools/list
	res, _ = http.Post(ts.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	var listResp struct {
		Result struct {
			Tools []map[string]any `json:"tools"`
		} `json:"result"`
	}
	_ = json.NewDecoder(res.Body).Decode(&listResp)
	_ = res.Body.Close()
	if len(listResp.Result.Tools) != 4 {
		t.Fatalf("expected 4 tools, got %d", len(listResp.Result.Tools))
	}

	// tools/call submit_audit_receipt
	res, _ = http.Post(ts.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"submit_audit_receipt","arguments":{"dry_run":true}}}`))
	var callResp map[string]any
	_ = json.NewDecoder(res.Body).Decode(&callResp)
	_ = res.Body.Close()
	if callResp["error"] != nil {
		t.Fatalf("unexpected RPC error: %+v", callResp)
	}
}
