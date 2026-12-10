package gvisor

import (
	"context"
	"errors"
	"net"
	"os"
	"time"

	clientpkg "github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/resolve"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// PreferTCPTunnel makes a TCP destination use the per-connection TCP tunnel
// instead of the L3 tunnel when the resource does not require L3.
//
// The L3 path nests the application's TCP inside the tunnel's own TCP, so WAN
// jitter reaches the application connection as late ACKs and collapses its
// congestion window to a few packets in flight. Measured on the same link and
// the same target: L3 43 KB/s, per-connection tunnel 941 KB/s. A gateway that
// refuses the tunnel falls back to L3, so reachability is unchanged.
//
// EASYCONNECT_L3_ONLY=1 restores the previous L3-first behaviour.
var PreferTCPTunnel = os.Getenv("EASYCONNECT_L3_ONLY") != "1"

// tcpTunnelOverride is a diagnostic switch that forces the per-connection TCP
// tunnel, including past CanUseTCPTunnel's own gating.
//
// EASYCONNECT_TCP_TUNNEL names a file; while that file exists, TCP uses the
// per-connection tunnel. A file rather than an environment variable so an A/B
// test does not need a restart.
var tcpTunnelOverride = os.Getenv("EASYCONNECT_TCP_TUNNEL")

func forceTCPTunnel() bool {
	if tcpTunnelOverride == "" {
		return false
	}
	_, err := os.Stat(tcpTunnelOverride)
	return err == nil
}

// DialTCP picks the transport a VPN connection actually uses: a dedicated TLS
// stream per connection (aTrust's TCP tunnel) or IP packets through the L3
// tunnel. The choice is per resource, so it also decides whether the L3 upload
// queue and buffers are even in play. Report the outcome when the stats sink is
// enabled; the worker's own log is discarded.
func (s *Stack) DialTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
	// A resource that prefers L3 keeps the L3 tunnel: the gateway only carries
	// those destinations there. Everything else tries the per-connection tunnel.
	forced := forceTCPTunnel()
	// A destination that explicitly refused the tunnel is remembered briefly so
	// repeated short connections to it do not each pay for a failed probe.
	// The key is the destination: a refusal for one target says nothing about
	// another, and a gateway-wide memory would push unrelated targets onto L3.
	if !forced && s.tunnelRefused(addr.String()) {
		// Record the reason without a transport= field: dialL3 reports the
		// transport that was actually used, so each dial logs it exactly once.
		statsLogf("dial %s tcp-tunnel skipped: recently refused for this target", addr.String())
		return s.dialL3(ctx, addr)
	}
	tryTunnel := forced || (!resolve.TCPPrefersL3(ctx) && (PreferTCPTunnel || s.endpoint.client.CanUseTCPTunnel()))
	if tryTunnel {
		// The preferred attempt gets its own budget: a gateway that silently
		// drops the TCP tunnel would otherwise consume the caller's whole dial
		// deadline and leave L3 no time to run, making the fallback useless.
		probeCtx, cancelProbe := tunnelProbeContext(ctx)
		conn, err := s.endpoint.client.DialTCP(probeCtx, addr)
		cancelProbe()
		if err == nil {
			statsLogf("dial %s transport=tcp-tunnel forced=%t", addr.String(), forced)
			return conn, nil
		}
		if ctx.Err() != nil {
			// The caller gave up; report that instead of a fallback we cannot do.
			return nil, ctx.Err()
		}
		if errors.Is(err, clientpkg.ErrTCPTunnelUnsupported) || errors.Is(err, clientpkg.ErrTCPTunnelTargetRefused) {
			s.rememberTunnelRefused(addr.String())
		}
		if !(forced || PreferTCPTunnel || s.AllowTCPFallback) {
			statsLogf("dial %s transport=tcp-tunnel failed: %v", addr.String(), err)
			return nil, err
		}
		statsLogf("dial %s transport=tcp-tunnel-failed fallback=l3 err=%v", addr.String(), err)
	}

	return s.dialL3(ctx, addr)
}

func (s *Stack) dialL3(ctx context.Context, addr *net.TCPAddr) (net.Conn, error) {
	conn, err := gonet.DialContextTCP(ctx, s.gvisorStack, tcpip.FullAddress{
		NIC:  NICID,
		Port: uint16(addr.Port),
		Addr: tcpip.AddrFromSlice(addr.IP),
	}, header.IPv4ProtocolNumber)
	if err != nil {
		statsLogf("dial %s transport=l3 failed: %v", addr.String(), err)
		return nil, err
	}
	statsLogf("dial %s transport=l3", addr.String())
	return conn, nil
}

// tunnelRefusalTTL bounds how long a refusal is remembered for one target.
// Short enough that a gateway change, a new session or a permission fix
// recovers quickly.
const tunnelRefusalTTL = 2 * time.Minute

// tunnelRefusalLimit bounds the memory. A refusal is per destination, so a
// browser session can touch many targets.
const tunnelRefusalLimit = 256

func (s *Stack) tunnelRefused(key string) bool {
	s.tunnelMu.Lock()
	defer s.tunnelMu.Unlock()
	until, ok := s.tunnelRefusedUntil[key]
	if !ok {
		return false
	}
	if time.Now().Before(until) {
		return true
	}
	delete(s.tunnelRefusedUntil, key)
	return false
}

func (s *Stack) rememberTunnelRefused(key string) {
	s.tunnelMu.Lock()
	defer s.tunnelMu.Unlock()
	if s.tunnelRefusedUntil == nil {
		s.tunnelRefusedUntil = make(map[string]time.Time, tunnelRefusalLimit)
	}
	now := time.Now()
	if len(s.tunnelRefusedUntil) >= tunnelRefusalLimit {
		for k, until := range s.tunnelRefusedUntil {
			if !now.Before(until) {
				delete(s.tunnelRefusedUntil, k)
			}
		}
		// Still full of live entries: drop one arbitrary key rather than grow
		// without bound. Losing a memory only costs one extra probe.
		if len(s.tunnelRefusedUntil) >= tunnelRefusalLimit {
			for k := range s.tunnelRefusedUntil {
				delete(s.tunnelRefusedUntil, k)
				break
			}
		}
	}
	s.tunnelRefusedUntil[key] = now.Add(tunnelRefusalTTL)
}

// tcpTunnelProbeBudget bounds the preferred per-connection tunnel attempt. The
// desktop dial budget is 5 s while the EasyConnect TCPP handshake has its own
// 15 s timeout, so an unbounded attempt could eat the whole budget.
const tcpTunnelProbeBudget = 3 * time.Second

// tunnelProbeContext gives the preferred attempt at most tcpTunnelProbeBudget
// and at most half of what the caller has left, so L3 always keeps the rest.
// Cancelling the caller still aborts the attempt immediately.
func tunnelProbeContext(ctx context.Context) (context.Context, context.CancelFunc) {
	budget := tcpTunnelProbeBudget
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining > 0 {
			if half := remaining / 2; half < budget {
				budget = half
			}
		}
	}
	return context.WithTimeout(ctx, budget)
}

func (s *Stack) DialUDP(ctx context.Context, addr *net.UDPAddr) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ip := addr.IP.To4()
	if ip == nil {
		return nil, &net.AddrError{Err: "VPN UDP requires an IPv4 address", Addr: addr.String()}
	}
	conn, err := gonet.DialUDP(s.gvisorStack, nil, &tcpip.FullAddress{
		NIC:  NICID,
		Port: uint16(addr.Port),
		Addr: tcpip.AddrFromSlice(ip),
	}, header.IPv4ProtocolNumber)
	if err != nil {
		return nil, err
	}
	return conn, nil
}
