// Package mcp implements a Streamable HTTP JSON-RPC 2.0 MCP endpoint mounted at /mcp on :3355.
package mcp

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/NRGdigital/nrg-asic-proxy/internal/audit"
	"github.com/NRGdigital/nrg-asic-proxy/internal/config"
)

// SubmitFunc saves (and optionally uploads if dryRun==false and consent granted) an audit receipt.
type SubmitFunc func(ctx context.Context, dryRun bool) (map[string]any, error)

// Config provides read/control hooks to the MCP HTTP handler.
type Config struct {
	Version   string
	Snapshots func() []audit.LiveSnapshot
	Routes    func() []config.RouteConfig
	Submit    SubmitFunc
}

// Server handles JSON-RPC 2.0 MCP calls over HTTP POST.
type Server struct {
	cfg Config
}

// NewServer creates an MCP http.Handler server.
func NewServer(cfg Config) *Server {
	return &Server{cfg: cfg}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

// ServeHTTP handles POST /mcp JSON-RPC requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpcRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		writeRPC(w, nil, nil, map[string]any{"code": -32700, "message": "parse error"})
		return
	}

	switch req.Method {
	case "initialize":
		writeRPC(w, req.ID, map[string]any{
			"protocolVersion": "2025-11-25",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "nrg-asic-proxy", "version": s.cfg.Version},
		}, nil)
	case "tools/list":
		writeRPC(w, req.ID, map[string]any{
			"tools": []map[string]any{
				{"name": "get_proxy_status", "description": "Summary of active routes, accepted/saved shares, RTT, and bandwidth reduction.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
				{"name": "get_worker_telemetry", "description": "Per-worker hashrate, model, firmware, and ASIC API readings.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
				{"name": "get_split_routes", "description": "Configured BTC/ZEC listener routes and upstream pool settings.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
				{"name": "submit_audit_receipt", "description": "Persist receipt locally (dry_run=true) or submit unless disabled via --no-report or CLI opt-out.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"dry_run": map[string]any{"type": "boolean", "default": true}}}},
			},
		}, nil)
	case "tools/call":
		s.handleToolCall(w, r, req)
	default:
		writeRPC(w, req.ID, nil, map[string]any{"code": -32601, "message": "method not found"})
	}
}

func (s *Server) handleToolCall(w http.ResponseWriter, r *http.Request, req rpcRequest) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil {
		writeRPC(w, req.ID, nil, map[string]any{"code": -32602, "message": "invalid params"})
		return
	}
	snaps := []audit.LiveSnapshot{}
	if s.cfg.Snapshots != nil {
		snaps = s.cfg.Snapshots()
	}

	var payload any
	switch p.Name {
	case "get_proxy_status":
		payload = map[string]any{"version": s.cfg.Version, "routes": snaps}
	case "get_worker_telemetry":
		workers := []audit.WorkerStats{}
		for _, sn := range snaps {
			workers = append(workers, sn.Workers...)
		}
		payload = map[string]any{"workers": workers}
	case "get_split_routes":
		routes := []config.RouteConfig{}
		if s.cfg.Routes != nil {
			routes = s.cfg.Routes()
		}
		payload = map[string]any{"routes": routes}
	case "submit_audit_receipt":
		args := struct {
			DryRun *bool `json:"dry_run"`
		}{}
		_ = json.Unmarshal(p.Arguments, &args)
		dryRun := true
		if args.DryRun != nil {
			dryRun = *args.DryRun
		}
		if s.cfg.Submit == nil {
			writeRPC(w, req.ID, nil, map[string]any{"code": -32000, "message": "submit handler unavailable"})
			return
		}
		res, err := s.cfg.Submit(r.Context(), dryRun)
		if err != nil {
			writeRPC(w, req.ID, toolText(map[string]any{"error": err.Error()}, true), nil)
			return
		}
		payload = res
	default:
		writeRPC(w, req.ID, nil, map[string]any{"code": -32602, "message": "unknown tool"})
		return
	}
	writeRPC(w, req.ID, toolText(payload, false), nil)
}

func toolText(v any, isErr bool) map[string]any {
	b, _ := json.Marshal(v)
	return map[string]any{
		"content": []map[string]string{{"type": "text", "text": string(b)}},
		"isError": isErr,
	}
}

func writeRPC(w http.ResponseWriter, id, result, rpcErr any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	resp := map[string]any{"jsonrpc": "2.0", "id": id}
	if rpcErr != nil {
		resp["error"] = rpcErr
	} else {
		resp["result"] = result
	}
	_ = json.NewEncoder(w).Encode(resp)
}
