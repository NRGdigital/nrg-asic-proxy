package agent_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/NRGdigital/nrg-asic-proxy/internal/agent"
)

func TestAgentSendOnce(t *testing.T) {
	var got map[string]any
	var gotToken string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/heartbeat" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		gotToken = r.Header.Get("X-Admin-Token")
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	a := agent.New(agent.Config{
		ProxyURL:     ts.URL,
		WorkerPrefix: "farm-rack-1",
		AdminToken:   "tok",
		StatsFunc:    func(_ context.Context) (int, float64) { return 4, 420e12 },
	})
	if err := a.SendOnce(context.Background()); err != nil {
		t.Fatalf("SendOnce: %v", err)
	}
	if gotToken != "tok" || got["worker_prefix"] != "farm-rack-1" || got["workers"].(float64) != 4 {
		t.Fatalf("unexpected heartbeat: token=%q body=%+v", gotToken, got)
	}
}
