package gvisor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/resolve"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	gs "gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// tunnelClient imitates an EasyConnect gateway that allocates a virtual IP:
// CanUseTCPTunnel reports false, yet the per-connection tunnel works.
type tunnelClient struct {
	client.Client
	dials int
	conn  net.Conn
}

func (c *tunnelClient) CanUseTCPTunnel() bool { return false }

func (c *tunnelClient) DialTCP(context.Context, *net.TCPAddr) (net.Conn, error) {
	c.dials++
	return c.conn, nil
}

// newDialTestStack builds the smallest stack that can attempt an L3 dial: one
// NIC whose link endpoint drops everything, so the dial only times out.
func newDialTestStack(t *testing.T, c client.Client) (*Stack, *channel.Endpoint) {
	t.Helper()
	g := gs.New(gs.Options{
		NetworkProtocols:   []gs.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []gs.TransportProtocolFactory{tcp.NewProtocol},
	})
	t.Cleanup(g.Destroy)
	link := channel.New(16, 1500, "")
	t.Cleanup(link.Close)
	if err := g.CreateNIC(NICID, link); err != nil {
		t.Fatal(err)
	}
	addr := tcpip.ProtocolAddress{
		Protocol:          header.IPv4ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), PrefixLen: 24},
	}
	if err := g.AddProtocolAddress(NICID, addr, gs.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	g.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: NICID}})
	return &Stack{gvisorStack: g, endpoint: &Endpoint{client: c}}, link
}

// l3Attempted reports whether the L3 stack put a packet on the NIC, which is
// what an L3 dial does. The link endpoint is where that is observable.
func l3Attempted(link *channel.Endpoint) bool {
	pkt := link.Read()
	if pkt == nil {
		return false
	}
	pkt.DecRef()
	return true
}

func preserveTransportSettings(t *testing.T) {
	t.Helper()
	path, prefer := TunnelStatsPath, PreferTCPTunnel
	TunnelStatsPath = ""
	t.Cleanup(func() { TunnelStatsPath, PreferTCPTunnel = path, prefer })
}

// A destination that does not require L3 must use the per-connection tunnel even
// when the client reports the tunnel as unavailable: that is the difference
// between 43 KB/s and 941 KB/s on a jittery link.
func TestDialTCPPrefersPerConnectionTunnel(t *testing.T) {
	preserveTransportSettings(t)
	PreferTCPTunnel = true

	want, got := net.Pipe()
	defer want.Close()
	defer got.Close()
	c := &tunnelClient{conn: got}
	s, _ := newDialTestStack(t, c)

	conn, err := s.DialTCP(context.Background(), &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 22})
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	if conn != got {
		t.Fatalf("DialTCP returned %T, want the tunnel connection", conn)
	}
	if c.dials != 1 {
		t.Fatalf("client dialed %d times, want 1", c.dials)
	}
}

// A resource that only the L3 tunnel can carry keeps the L3 tunnel.
func TestDialTCPKeepsL3ForL3OnlyResource(t *testing.T) {
	preserveTransportSettings(t)
	PreferTCPTunnel = true

	c := &tunnelClient{}
	s, _ := newDialTestStack(t, c)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	ctx = context.WithValue(ctx, resolve.ContextKeyIPResource, client.IPResource{
		IPMin: net.IPv4(10, 0, 0, 2), IPMax: net.IPv4(10, 0, 0, 2),
		Protocol: "tcp", PortMin: 22, PortMax: 22, EnableTCPPrefL3: true,
	})

	if _, err := s.DialTCP(ctx, &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 22}); err == nil {
		t.Fatal("L3 dial to a blackholed link succeeded")
	}
	if c.dials != 0 {
		t.Fatalf("client dialed %d times for an L3-only resource, want 0", c.dials)
	}
}

// A dial that blocks until its context ends stands in for a gateway that
// silently drops the TCP tunnel.
type silentTunnelClient struct {
	client.Client
	dials  int
	cancel chan struct{}
}

var errTunnelProbe = errors.New("tunnel probe failed")

func (c *silentTunnelClient) CanUseTCPTunnel() bool { return false }

func (c *silentTunnelClient) DialTCP(ctx context.Context, _ *net.TCPAddr) (net.Conn, error) {
	c.dials++
	select {
	case <-ctx.Done():
		return nil, errTunnelProbe
	case <-c.cancel:
		return nil, errTunnelProbe
	}
}

// A gateway that silently drops the preferred tunnel must not consume the
// caller's whole dial budget: L3 has to get a chance to run. Before the probe
// sub-budget, this returned the tunnel error and never reached L3.
func TestDialTCPFallsBackAfterSilentTunnelTimeout(t *testing.T) {
	preserveTransportSettings(t)
	PreferTCPTunnel = true

	c := &silentTunnelClient{}
	s, link := newDialTestStack(t, c)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := s.DialTCP(ctx, &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 22})
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("dial to a blackholed link succeeded")
	}
	if c.dials != 1 {
		t.Fatalf("tunnel dialed %d times, want 1", c.dials)
	}
	// The decisive assertion: the L3 dial must actually have run. Without the
	// probe sub-budget the tunnel eats the caller's whole deadline and no
	// packet ever reaches the NIC.
	if !l3Attempted(link) {
		t.Fatalf("no packet reached the NIC after %s; the L3 fallback never ran", elapsed)
	}
}

// Caller cancellation still aborts immediately instead of running the fallback.
func TestDialTCPCallerCancelAbortsImmediately(t *testing.T) {
	preserveTransportSettings(t)
	PreferTCPTunnel = true

	c := &silentTunnelClient{}
	s, link := newDialTestStack(t, c)
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		_, err := s.DialTCP(ctx, &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 22})
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("DialTCP returned %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("DialTCP ignored caller cancellation")
	}
	if l3Attempted(link) {
		t.Fatal("a cancelled dial still ran the L3 fallback")
	}
}

// A gateway that rejects the tunnel outright falls back without waiting.
func TestDialTCPFallsBackOnExplicitRejection(t *testing.T) {
	preserveTransportSettings(t)
	PreferTCPTunnel = true

	c := &rejectingTunnelClient{}
	s, link := newDialTestStack(t, c)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := s.DialTCP(ctx, &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 22})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("dial to a blackholed link succeeded")
	}
	if errors.Is(err, errTunnelProbe) {
		t.Fatal("returned the tunnel rejection instead of falling back")
	}
	if !l3Attempted(link) {
		t.Fatal("no packet reached the NIC; the L3 fallback never ran")
	}
	// A rejection must not consume the budget before L3 starts: the whole dial
	// should stay within the caller's 100 ms plus slack.
	if elapsed > 200*time.Millisecond {
		t.Fatalf("fallback took %s; it waited before trying L3", elapsed)
	}
}

type rejectingTunnelClient struct{ client.Client }

func (c *rejectingTunnelClient) CanUseTCPTunnel() bool { return false }

func (c *rejectingTunnelClient) DialTCP(context.Context, *net.TCPAddr) (net.Conn, error) {
	return nil, errTunnelProbe
}

func TestDialTCPL3OnlyKeepsPreviousBehaviour(t *testing.T) {
	preserveTransportSettings(t)
	PreferTCPTunnel = false

	c := &tunnelClient{}
	s, _ := newDialTestStack(t, c)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	if _, err := s.DialTCP(ctx, &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 22}); err == nil {
		t.Fatal("L3 dial to a blackholed link succeeded")
	}
	if c.dials != 0 {
		t.Fatalf("client dialed %d times with PreferTCPTunnel off, want 0", c.dials)
	}
}

// dialWithBudget runs one dial with its own fresh context, the way a real
// request does. Reusing a context that already timed out would not represent a
// new connection.
func dialWithBudget(t *testing.T, s *Stack, target *net.TCPAddr, budget time.Duration) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	_, err := s.DialTCP(ctx, target)
	return err
}

// A refusal for one destination must not disable the tunnel for another: a
// C03 CONNECT RESOURCE failure is about that address and port only.
func TestDialTCPResourceRefusalDoesNotAffectOtherTargets(t *testing.T) {
	preserveTransportSettings(t)
	PreferTCPTunnel = true

	c := &perTargetTunnelClient{refused: net.IPv4(10, 0, 0, 2)}
	s, _ := newDialTestStack(t, c)
	refused := &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 22}
	other := &net.TCPAddr{IP: net.IPv4(10, 0, 0, 3), Port: 443}

	if err := dialWithBudget(t, s, refused, 100*time.Millisecond); err == nil {
		t.Fatal("dial to a blackholed link succeeded")
	}
	if c.dials != 1 {
		t.Fatalf("tunnel dialed %d times, want 1", c.dials)
	}
	// The same target is remembered.
	if err := dialWithBudget(t, s, refused, 100*time.Millisecond); err == nil {
		t.Fatal("dial to a blackholed link succeeded")
	}
	if c.dials != 1 {
		t.Fatalf("refused target was probed again (%d dials), want the memory to apply", c.dials)
	}
	// A different target must still get its chance.
	if err := dialWithBudget(t, s, other, 100*time.Millisecond); err == nil {
		t.Fatal("dial to a blackholed link succeeded")
	}
	if c.dials != 2 {
		t.Fatalf("unrelated target got %d tunnel dials, want 2 total", c.dials)
	}
}

// The memory expires, so a fixed permission or gateway change recovers.
func TestDialTCPRefusalMemoryExpires(t *testing.T) {
	preserveTransportSettings(t)
	PreferTCPTunnel = true

	c := &unsupportedTunnelClient{}
	s, _ := newDialTestStack(t, c)
	target := &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 22}

	if err := dialWithBudget(t, s, target, 100*time.Millisecond); err == nil {
		t.Fatal("dial to a blackholed link succeeded")
	}
	if c.dials != 1 {
		t.Fatalf("tunnel dialed %d times, want 1", c.dials)
	}
	// Expire the memory the way the TTL would.
	s.tunnelMu.Lock()
	s.tunnelRefusedUntil[target.String()] = time.Now().Add(-time.Second)
	s.tunnelMu.Unlock()

	if err := dialWithBudget(t, s, target, 100*time.Millisecond); err == nil {
		t.Fatal("dial to a blackholed link succeeded")
	}
	if c.dials != 2 {
		t.Fatalf("tunnel dialed %d times after expiry, want 2", c.dials)
	}
}

// A forced probe ignores the memory: the operator asked for this transport.
func TestDialTCPForcedProbeIgnoresRefusalMemory(t *testing.T) {
	preserveTransportSettings(t)
	PreferTCPTunnel = true

	path := filepath.Join(t.TempDir(), "force")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := tcpTunnelOverride
	tcpTunnelOverride = path
	t.Cleanup(func() { tcpTunnelOverride = old })

	c := &unsupportedTunnelClient{}
	s, _ := newDialTestStack(t, c)
	target := &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 22}

	for i := 1; i <= 2; i++ {
		if err := dialWithBudget(t, s, target, 100*time.Millisecond); err == nil {
			t.Fatal("dial to a blackholed link succeeded")
		}
		if c.dials != i {
			t.Fatalf("after %d forced dials the tunnel was probed %d times, want %d", i, c.dials, i)
		}
	}
}

// A transient failure must not be remembered: the next connection retries.
func TestDialTCPDoesNotRememberTransientFailure(t *testing.T) {
	preserveTransportSettings(t)
	PreferTCPTunnel = true

	c := &transientTunnelClient{}
	s, _ := newDialTestStack(t, c)
	target := &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 22}

	for i := 1; i <= 2; i++ {
		if err := dialWithBudget(t, s, target, 100*time.Millisecond); err == nil {
			t.Fatal("dial to a blackholed link succeeded")
		}
		if c.dials != i {
			t.Fatalf("after %d dials the tunnel was probed %d times, want %d", i, c.dials, i)
		}
	}
}

// perTargetTunnelClient refuses the tunnel only for one destination, the shape
// of a C03 CONNECT RESOURCE rejection.
type perTargetTunnelClient struct {
	client.Client
	dials   int
	refused net.IP
}

func (c *perTargetTunnelClient) CanUseTCPTunnel() bool { return false }

func (c *perTargetTunnelClient) DialTCP(_ context.Context, addr *net.TCPAddr) (net.Conn, error) {
	c.dials++
	if addr.IP.Equal(c.refused) {
		return nil, fmt.Errorf("%w: C03 unexpected response", client.ErrTCPTunnelTargetRefused)
	}
	return nil, context.DeadlineExceeded
}

type unsupportedTunnelClient struct {
	client.Client
	dials int
}

func (c *unsupportedTunnelClient) CanUseTCPTunnel() bool { return false }

func (c *unsupportedTunnelClient) DialTCP(context.Context, *net.TCPAddr) (net.Conn, error) {
	c.dials++
	return nil, fmt.Errorf("%w: C01 unexpected response", client.ErrTCPTunnelUnsupported)
}

type transientTunnelClient struct {
	client.Client
	dials int
}

func (c *transientTunnelClient) CanUseTCPTunnel() bool { return false }

func (c *transientTunnelClient) DialTCP(context.Context, *net.TCPAddr) (net.Conn, error) {
	c.dials++
	return nil, context.DeadlineExceeded
}
