package underlay

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/mythologyli/zju-connect/client"
)

// UIDExcludedOptions describes a host-confirmed VPN UID bypass. It deliberately
// does not enable Linux interface discovery or privileged socket binding.
// The host must rebuild sessions when Epoch or the physical DNS set changes.
type UIDExcludedOptions struct {
	Confirmed  bool
	Epoch      uint64
	DNSServers []string
}

type UIDExcludedDialer struct {
	ctx     context.Context
	cancel  context.CancelFunc
	dialer  net.Dialer
	dnsDial client.DialContextFunc
	once    sync.Once
}

func NewUIDExcluded(options UIDExcludedOptions) (*UIDExcludedDialer, error) {
	if !options.Confirmed || options.Epoch == 0 || len(options.DNSServers) == 0 || len(options.DNSServers) > 8 {
		return nil, errors.New("UID bypass requires a confirmed policy, network epoch and physical DNS servers")
	}
	servers := make([]string, 0, len(options.DNSServers))
	for _, value := range options.DNSServers {
		address, err := netip.ParseAddr(value)
		if err != nil || !address.Is4() || address.IsLoopback() || address.IsUnspecified() || address.IsMulticast() || address.IsLinkLocalUnicast() {
			return nil, errors.New("physical DNS must contain IPv4 server addresses")
		}
		servers = append(servers, net.JoinHostPort(address.String(), strconv.Itoa(53)))
	}
	life, cancel := context.WithCancel(context.Background())
	d := &UIDExcludedDialer{ctx: life, cancel: cancel}
	d.dnsDial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var last error
		for _, server := range servers {
			conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, server)
			if err == nil {
				return conn, nil
			}
			last = err
		}
		return nil, last
	}
	d.dialer = net.Dialer{Timeout: 20 * time.Second, Resolver: &net.Resolver{PreferGo: true, Dial: d.dnsDial}}
	return d, nil
}

func (d *UIDExcludedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if err := d.ctx.Err(); err != nil {
		return nil, net.ErrClosed
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(d.ctx, cancel)
	defer stop()
	defer cancel()
	return d.dialer.DialContext(ctx, network, address)
}

// ExcludeIP never switches this adapter into SO_BINDTODEVICE mode. Exclusion
// belongs to the already confirmed Android UID policy, including child workers.
func (d *UIDExcludedDialer) ExcludeIP(net.IP) {}

func (d *UIDExcludedDialer) Close() error {
	d.once.Do(d.cancel)
	return nil
}

// DialDNS ignores system resolver addresses supplied after the VPN is active.
func (d *UIDExcludedDialer) DialDNS(ctx context.Context, network, address string) (net.Conn, error) {
	if err := d.ctx.Err(); err != nil {
		return nil, net.ErrClosed
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(d.ctx, cancel)
	defer stop()
	defer cancel()
	return d.dnsDial(ctx, network, address)
}
