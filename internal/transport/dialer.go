package transport

import (
	"context"
	"net"
)

// UpstreamDialer opens outbound TCP connections to upstream mining pools.
// Open Core defaults to net.Dialer; Pro editions can inject Tor/SOCKS5 dialers
// without modifying Stratum V1 or V2 transport code.
type UpstreamDialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// DialerFunc adapts a plain function into an UpstreamDialer.
type DialerFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// DialContext invokes f(ctx, network, addr).
func (f DialerFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}
