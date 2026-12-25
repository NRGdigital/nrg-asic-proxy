package telemetry

import (
	"sync"
	"testing"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

func TestRecorderConcurrentEmit(t *testing.T) {
	var rec Recorder
	const goroutines = 50
	const perGoroutine = 20

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func() {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				rec.Emit(TelemetryEvent{
					At:        time.Now(),
					Kind:      KindBytes,
					Coin:      transport.CoinBTC,
					Direction: DirWANOut,
					Bytes:     128,
				})
			}
		}()
	}
	wg.Wait()

	wantCount := goroutines * perGoroutine
	if got := rec.Count(KindBytes); got != wantCount {
		t.Fatalf("Count=%d want %d", got, wantCount)
	}
	if got := rec.Bytes(DirWANOut); got != int64(wantCount)*128 {
		t.Fatalf("Bytes=%d want %d", got, int64(wantCount)*128)
	}
	if got := len(rec.Events()); got != wantCount {
		t.Fatalf("len(Events)=%d want %d", got, wantCount)
	}
	var nop Nop
	nop.Emit(TelemetryEvent{Kind: KindJob})
}
