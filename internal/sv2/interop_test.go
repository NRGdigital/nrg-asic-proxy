//go:build interop

package sv2_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/sv2"
	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
)

// TestInterop_PoolSV2 validates a real Noise_NX handshake, authority key check,
// SetupConnection, and mining channel open against a live SV2 pool or Dockerized SRI pool_sv2.
func TestInterop_PoolSV2(t *testing.T) {
	addr := os.Getenv("NRG_SV2_INTEROP_ADDR")
	key := os.Getenv("NRG_SV2_AUTHORITY_KEY")
	if addr == "" || key == "" {
		t.Skip("set NRG_SV2_INTEROP_ADDR and NRG_SV2_AUTHORITY_KEY to run SV2 interop test")
	}
	worker := os.Getenv("NRG_SV2_INTEROP_WORKER")
	if worker == "" {
		worker = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh.interop"
	}

	url := fmt.Sprintf("stratum2+tcp://%s/%s", addr, key)
	c, err := sv2.NewClient(url, sv2.WithPoolSlug("interop"), sv2.WithWorker(worker), sv2.WithNominalHashRate(1e12))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	sess, err := c.Connect(ctx)
	if err != nil {
		t.Fatalf("Connect(%s): %v", addr, err)
	}
	t.Logf("SV2 connected: channel=%d extranonce_prefix=%x extranonce_size=%d encrypted=%v handshake_rtt=%s",
		sess.ChannelID, sess.ExtranoncePrefix, sess.ExtranonceSize, sess.Encrypted, c.Stats().HandshakeRTT)

	if sess.Protocol != transport.ProtoSV2 || !sess.Encrypted {
		t.Fatalf("unexpected session: %+v", sess)
	}
}
