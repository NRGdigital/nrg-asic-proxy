package asicapi_test

import (
	"context"
	"encoding/json"
	"math"
	"net"
	"testing"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/asicapi"
)

func startMockCGMiner(t *testing.T, responses map[string]string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				n, err := conn.Read(buf)
				if err != nil || n == 0 {
					return
				}
				var req struct {
					Command string `json:"command"`
				}
				_ = json.Unmarshal(buf[:n], &req)
				resp, ok := responses[req.Command]
				if !ok {
					resp = `{"STATUS":[{"STATUS":"E","Msg":"unknown"}],"id":1}`
				}
				_, _ = conn.Write(append([]byte(resp), 0))
			}(c)
		}
	}()
	return "tcp://" + ln.Addr().String()
}

func TestCanaanAvalonEstatsFixture(t *testing.T) {
	// Representative Avalon Q / Nano 3 pipe-delimited estats fixture.
	fixtures := map[string]string{
		"version": `{"STATUS":[{"STATUS":"S"}],"VERSION":[{"CGMiner":"4.11.1","API":"3.7","Type":"Avalon Q"}],"id":1}`,
		"summary": `{"STATUS":[{"STATUS":"S"}],"SUMMARY":[{"Elapsed":1200,"GHS 5s":90120.0,"Accepted":42,"Rejected":1}],"id":1}`,
		"estats":  `{"STATUS":[{"STATUS":"S"}],"STATS":[{"STATS":0,"ID":"AVALON0","MM ID0":"VER[24101201_abc] | MODEL[Avalon Q] | GHSspd[90500.5] | GHSavg[89900.0] | MTmax[68 65 66] | Fan1[3400] | PS[0 1200 12 100 1674 12]"}],"id":1}`,
	}
	ep := startMockCGMiner(t, fixtures)
	p := asicapi.NewPoller(2 * time.Second)
	snap, err := p.Poll(context.Background(), "avalon-q-1", ep)
	if err != nil {
		t.Fatalf("Poll Avalon: %v", err)
	}
	if snap.Vendor != "canaan" || snap.Model != "Canaan Avalon Q" || snap.FirmwareFamily != "avalon_stock" || snap.FirmwareString != "24101201_abc" {
		t.Fatalf("unexpected Avalon identity: %+v", snap)
	}
	if math.Abs(snap.HashrateHS-90500.5e9) > 1e6 {
		t.Fatalf("unexpected Avalon hashrate: %.0f", snap.HashrateHS)
	}
	if snap.PowerWatts != 1674 || snap.TempMaxC != 68 || snap.FanRPM != 3400 || snap.Accepted != 42 || snap.Rejected != 1 {
		t.Fatalf("unexpected Avalon metrics: %+v", snap)
	}
}

func TestCanaanAvalonNano3GenericCGMinerFixture(t *testing.T) {
	// Generic CGMiner 4.11.1 VERSION reply with Avalon Nano 3 markers only in estats.
	fixtures := map[string]string{
		"version": `{"STATUS":[{"STATUS":"S"}],"VERSION":[{"CGMiner":"4.11.1","API":"3.7"}],"id":1}`,
		"summary": `{"STATUS":[{"STATUS":"S"}],"SUMMARY":[{"Elapsed":900,"GHS 5s":4120.0,"Accepted":15,"Rejected":0}],"id":1}`,
		"estats":  `{"STATUS":[{"STATUS":"S"}],"STATS":[{"STATS":0,"ID":"AVANANO0","MM ID0":"Ver[nano3-24081201] Core[A3198S] GHSspd[4105.2] GHSmm[4000.0] TMax[72] Fan1[2900] PS[0 1200 12 100 138 12]"}],"id":1}`,
	}
	ep := startMockCGMiner(t, fixtures)
	p := asicapi.NewPoller(2 * time.Second)
	snap, err := p.Poll(context.Background(), "nano3-1", ep)
	if err != nil {
		t.Fatalf("Poll Nano 3: %v", err)
	}
	if snap.Vendor != "canaan" || snap.Model != "Canaan Avalon Nano 3" || snap.FirmwareFamily != "avalon_stock" || snap.FirmwareString != "nano3-24081201" {
		t.Fatalf("unexpected Nano 3 identity: %+v", snap)
	}
	if math.Abs(snap.HashrateHS-4105.2e9) > 1e6 || snap.PowerWatts != 138 || snap.TempMaxC != 72 || snap.FanRPM != 2900 {
		t.Fatalf("unexpected Nano 3 metrics: %+v", snap)
	}
}

func TestWhatsminerFixture(t *testing.T) {
	fixtures := map[string]string{
		"version":     `{"STATUS":[{"STATUS":"S"}],"VERSION":[{"CGMiner":"2.0.0","API":"3.7"}],"id":1}`,
		"get_version": `{"STATUS":"S","When":1700000000,"Code":131,"Msg":{"api_ver":"2.0.4","fw_ver":"20240901.15.Rel","platform":"H616","model":"Whatsminer M60S"},"Description":"Version"}`,
		"summary":     `{"STATUS":[{"STATUS":"S"}],"SUMMARY":[{"Elapsed":600,"MHS 5s":186000000.0,"Power":3440,"Accepted":18,"Rejected":0}],"id":1}`,
		"edevs":       `{"STATUS":[{"STATUS":"S"}],"DEVS":[{"ASC":0,"MHS 5s":62000000.0,"Temperature":71.5,"Fan Speed In":4800},{"ASC":1,"MHS 5s":62000000.0,"Temperature":73.0,"Fan Speed In":4900},{"ASC":2,"MHS 5s":62000000.0,"Temperature":70.0,"Fan Speed In":4750}],"id":1}`,
	}
	ep := startMockCGMiner(t, fixtures)
	p := asicapi.NewPoller(2 * time.Second)
	snap, err := p.Poll(context.Background(), "wm-m60s", ep)
	if err != nil {
		t.Fatalf("Poll Whatsminer: %v", err)
	}
	if snap.Vendor != "microbt" || snap.Model != "Whatsminer M60S" || snap.FirmwareString != "20240901.15.Rel" {
		t.Fatalf("unexpected Whatsminer identity: %+v", snap)
	}
	if math.Abs(snap.HashrateHS-186e12) > 1e9 {
		t.Fatalf("unexpected Whatsminer hashrate: %.0f", snap.HashrateHS)
	}
	if snap.PowerWatts != 3440 || snap.TempMaxC != 73.0 || snap.FanRPM != 4900 {
		t.Fatalf("unexpected Whatsminer metrics: %+v", snap)
	}
}

func TestAntminerS21StockFixture(t *testing.T) {
	fixtures := map[string]string{
		"version": `{"STATUS":[{"STATUS":"S"}],"VERSION":[{"BMMiner":"2.0.0","API":"3.1","Type":"Antminer S21 Pro"}],"id":1}`,
		"summary": `{"STATUS":[{"STATUS":"S"}],"SUMMARY":[{"Elapsed":3600,"GHS 5s":234500.0,"Accepted":512,"Rejected":2}],"id":1}`,
	}
	ep := startMockCGMiner(t, fixtures)
	p := asicapi.NewPoller(2 * time.Second)
	snap, err := p.Poll(context.Background(), "S2101", ep)
	if err != nil {
		t.Fatalf("Poll Antminer S21 Pro: %v", err)
	}
	if snap.Vendor != "bitmain" || snap.Model != "Antminer S21 Pro" || snap.FirmwareFamily != "bitmain_stock" || snap.FirmwareString != "2.0.0" {
		t.Fatalf("unexpected S21 identity: %+v", snap)
	}
	if math.Abs(snap.HashrateHS-234.5e12) > 1e9 || snap.Accepted != 512 || snap.Rejected != 2 {
		t.Fatalf("unexpected S21 metrics: %+v", snap)
	}
}
