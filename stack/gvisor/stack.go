package gvisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	clientpkg "github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/client/easyconnect"
	"github.com/mythologyli/zju-connect/internal/hook_func"
	"github.com/mythologyli/zju-connect/internal/ippool"
	"github.com/mythologyli/zju-connect/internal/zcdns"
	"github.com/mythologyli/zju-connect/log"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// ProcessExitOnShutdown lets a standalone helper end the process on a server
// SHUTDOWN; an embedder such as a GUI leaves it false and survives.
var ProcessExitOnShutdown = false

type Stack struct {
	// AllowTCPFallback is an embedder's explicit fallback switch. The stack now
	// falls back to L3 by itself whenever it preferred the TCP tunnel and the
	// gateway refused it, so this only widens that for other callers.
	AllowTCPFallback bool
	gvisorStack      *stack.Stack
	resolve          zcdns.LocalServer
	ipPool           *ippool.IPPool[[]clientpkg.DomainResource]

	endpoint *Endpoint
	ipMu     sync.Mutex
	ip       tcpip.Address

	// tunnelRefusedUntil remembers destinations whose tunnel was explicitly
	// refused, keyed by "ip:port". A refusal for one target must not disable
	// the tunnel for another; transient failures are never recorded here.
	tunnelMu           sync.Mutex
	tunnelRefusedUntil map[string]time.Time
}

const NICID tcpip.NICID = 1
const MTU uint32 = 1400
const maxInboundPacketSize = 1500

// outboundQueueSize bounds the packets waiting for the L3 tunnel write.
//
// gVisor calls LinkWriter.WritePackets from inside the sending TCP endpoint's
// lock (sendData/sendRaw are annotated +checklocks:e.mu) and, on the receive
// side, from the single goroutine running Stack.Run. A tunnel write that blocks
// there therefore also freezes ACK processing for every other connection. The
// queue below keeps the blocking write out of that lock; only a tunnel that is
// genuinely saturated long enough to fill the queue applies backpressure.
const outboundQueueSize = 4096

type Endpoint struct {
	client clientpkg.Client

	dispatcher stack.NetworkDispatcher

	// outCh holds joined IPv4 packets waiting for the tunnel. It is drained by
	// the single goroutine started in Start, which preserves packet order.
	outCh chan []byte
	done  chan struct{}

	started   atomic.Bool
	closeOnce sync.Once
	// writerDone closes when the writer goroutine returns, so callers and tests
	// can tell whether it is still draining an in-flight tunnel write.
	writerDone chan struct{}

	stats    atomic.Bool
	counters tunnelCounters
}

func (ep *Endpoint) ParseHeader(*stack.PacketBuffer) bool {
	return true
}

func (ep *Endpoint) MTU() uint32 {
	return MTU
}

func (ep *Endpoint) SetMTU(mtu uint32) {
	log.Printf("don't support change MTU from %d to %d", MTU, mtu)
}

func (ep *Endpoint) MaxHeaderLength() uint16 {
	return 0
}

func (ep *Endpoint) LinkAddress() tcpip.LinkAddress {
	return ""
}

func (ep *Endpoint) SetLinkAddress(addr tcpip.LinkAddress) {}

func (ep *Endpoint) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityNone
}

func (ep *Endpoint) Attach(dispatcher stack.NetworkDispatcher) {
	ep.dispatcher = dispatcher
}

func (ep *Endpoint) IsAttached() bool {
	return ep.dispatcher != nil
}

func (ep *Endpoint) Wait() {}

func (ep *Endpoint) ARPHardwareType() header.ARPHardwareType {
	return header.ARPHardwareNone
}

func (ep *Endpoint) AddHeader(*stack.PacketBuffer) {}

func (ep *Endpoint) Close() { ep.Stop() }

func (ep *Endpoint) SetOnCloseAction(func()) {}

// WritePackets is called when get packets from gVisor stack. Then it sends them to VPN server.
//
// It must not block on the tunnel: it runs on the sender's lock. Packets are
// handed to the writer goroutine started by Start.
func (ep *Endpoint) WritePackets(list stack.PacketBufferList) (int, tcpip.Error) {
	for _, packetBuffer := range list.AsSlice() {
		ep.enqueue(joinPacketSlices(packetBuffer.AsSlices()))
	}

	return list.Len(), nil
}

// enqueue hands one IPv4 packet to the writer goroutine. Before Start there is
// no tunnel yet, which is the same state that used to drop packets silently.
func (ep *Endpoint) enqueue(buf []byte) {
	if !ep.started.Load() {
		return
	}
	select {
	case <-ep.done:
		return
	default:
	}
	select {
	case ep.outCh <- buf:
	case <-ep.done:
	}
}

// Start publishes the tunnel connection and drains the outbound queue in a
// dedicated goroutine, so the blocking tunnel write never runs under a gVisor
// endpoint lock. Only the first call has an effect.
func (ep *Endpoint) Start(conn io.ReadWriteCloser) {
	// NewStack always initialises these; the lazy form keeps a hand-built
	// Endpoint (tests) from queueing into a nil channel and hanging.
	if ep.outCh == nil {
		ep.outCh = make(chan []byte, outboundQueueSize)
	}
	if ep.done == nil {
		ep.done = make(chan struct{})
	}
	if !ep.started.CompareAndSwap(false, true) {
		return
	}
	ep.writerDone = make(chan struct{})
	if TunnelStatsPath != "" {
		ep.stats.Store(true)
		go ep.reportLoop()
	}
	go ep.writeLoop(conn)
}

func (ep *Endpoint) writeLoop(conn io.ReadWriteCloser) {
	defer close(ep.writerDone)
	for {
		select {
		case <-ep.done:
			return
		case buf := <-ep.outCh:
			// Stop may have closed done after this packet was dequeued. With
			// both cases ready the select above picks at random, so a backlog
			// would otherwise start another tunnel write after Stop.
			select {
			case <-ep.done:
				return
			default:
			}
			stats := ep.stats.Load()
			var start time.Time
			if stats {
				start = time.Now()
			}
			n, err := conn.Write(buf)
			if stats {
				ep.recordWrite(len(buf), time.Since(start))
			}
			if err != nil {
				ep.handleWriteError(err)
				continue
			}
			log.DebugPrintf("Send: wrote %d bytes", n)
			log.DebugDumpHex(buf[:n])
		}
	}
}

// TunnelStatsPath enables a five-second throughput report when non-empty
// (EASYCONNECT_TUNNEL_STATS=<path>). The value "1" means
// <temp>/connect-hub-l3stats.log.
//
// The report goes to a file, not to the log, because the worker process runs
// with os.Stdout/os.Stderr on /dev/null and log output discarded: upstream
// diagnostics carry session tokens, so the desktop never forwards them. A
// tunnel report written to the log would never reach the user.
var TunnelStatsPath = statsPathFromEnv()

func statsPathFromEnv() string {
	value := os.Getenv("EASYCONNECT_TUNNEL_STATS")
	switch value {
	case "":
		return ""
	case "1":
		return filepath.Join(os.TempDir(), "connect-hub-l3stats.log")
	}
	return value
}

const statsInterval = 5 * time.Second

type tunnelCounters struct {
	upPackets   atomic.Uint64
	upBytes     atomic.Uint64
	blockNanos  atomic.Uint64
	blockMax    atomic.Uint64
	downPackets atomic.Uint64
	downBytes   atomic.Uint64
}

func (c *tunnelCounters) recordWrite(size int, blocked time.Duration) {
	c.upPackets.Add(1)
	c.upBytes.Add(uint64(size))
	nanos := uint64(blocked)
	c.blockNanos.Add(nanos)
	for {
		max := c.blockMax.Load()
		if nanos <= max || c.blockMax.CompareAndSwap(max, nanos) {
			return
		}
	}
}

func (c *tunnelCounters) recordRead(size int) {
	c.downPackets.Add(1)
	c.downBytes.Add(uint64(size))
}

func (ep *Endpoint) recordWrite(size int, blocked time.Duration) {
	ep.counters.recordWrite(size, blocked)
}

// recordRead counts one inbound packet; Stack.Run calls it per delivered packet.
func (ep *Endpoint) recordRead(size int) {
	if ep.stats.Load() {
		ep.counters.recordRead(size)
	}
}

func (ep *Endpoint) reportLoop() {
	sink, err := os.OpenFile(TunnelStatsPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer sink.Close()
	ticker := time.NewTicker(statsInterval)
	defer ticker.Stop()
	var lastUpPackets, lastUpBytes, lastDownPackets, lastDownBytes, lastBlock uint64
	for {
		select {
		case <-ep.done:
			return
		case <-ticker.C:
			upPackets := ep.counters.upPackets.Load()
			upBytes := ep.counters.upBytes.Load()
			downPackets := ep.counters.downPackets.Load()
			downBytes := ep.counters.downBytes.Load()
			block := ep.counters.blockNanos.Load()
			blockMax := time.Duration(ep.counters.blockMax.Swap(0))

			seconds := statsInterval.Seconds()
			avgBlock := time.Duration(0)
			if delta := upPackets - lastUpPackets; delta > 0 {
				avgBlock = time.Duration((block - lastBlock) / delta)
			}
			// Label the transport explicitly: these counters cover the L3 path
			// only. Traffic on the per-connection TCP tunnel is measured by the
			// hub-side relay counter, so a reader must not read zeros here as
			// "the tunnel is idle".
			fmt.Fprintf(sink, "%s l3-transport stats: up %d pkt/s %s/s avgWrite=%s maxWrite=%s queue=%d/%d down %d pkt/s %s/s\n",
				time.Now().Format("15:04:05"),
				int(float64(upPackets-lastUpPackets)/seconds),
				byteRate(upBytes-lastUpBytes, seconds),
				avgBlock.Round(time.Microsecond),
				blockMax.Round(time.Microsecond),
				len(ep.outCh), outboundQueueSize,
				int(float64(downPackets-lastDownPackets)/seconds),
				byteRate(downBytes-lastDownBytes, seconds))
			lastUpPackets, lastUpBytes = upPackets, upBytes
			lastDownPackets, lastDownBytes = downPackets, downBytes
			lastBlock = block
		}
	}
}

var statsLogMu sync.Mutex

// statsLogf appends one diagnostic line to the tunnel stats file. The worker
// process discards its log output, so a file is the only sink that reaches the
// user.
func statsLogf(format string, args ...any) {
	if TunnelStatsPath == "" {
		return
	}
	statsLogMu.Lock()
	defer statsLogMu.Unlock()
	sink, err := os.OpenFile(TunnelStatsPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer sink.Close()
	fmt.Fprintf(sink, "%s "+format+"\n", append([]any{time.Now().Format("15:04:05")}, args...)...)
}

func byteRate(bytes uint64, seconds float64) string {
	return fmt.Sprintf("%.1f KB", float64(bytes)/seconds/1024)
}

// when it ran inline. Errors that end the session stop the writer; a closed
// tunnel with gVisor still retransmitting is the normal shape of 断开, and
// panicking there would run outside every recover.
func (ep *Endpoint) handleWriteError(err error) {
	if errors.Is(err, clientpkg.ErrResourceNotFound) {
		log.Printf("%v", err)
		return
	}

	// Server-initiated SHUTDOWN: known terminal state from
	// sangfor (cmd 0x08). No point retrying; run the registered
	// cleanup hooks (DNS revert, tun device close, etc.) and
	// exit so systemd / a wrapper can do a fresh login. This
	// is strictly better than panicking with a gvisor stack
	// trace, which obscures the actual cause.
	if errors.Is(err, easyconnect.ErrSangforShutdown) {
		log.Printf("WritePackets: 服务器 SHUTDOWN，运行清理钩子")
		statsLogf("tunnel write terminal: server SHUTDOWN")
		ep.Stop()
		if !hook_func.IsTerminal() {
			hook_func.ExecTerminalFunc(context.Background())
		}
		// The standalone helper exits so a wrapper can restart it
		// cleanly. Inside the GUI that would close the whole app,
		// so only the helper asks for an exit.
		if ProcessExitOnShutdown {
			os.Exit(2)
		}
		return
	}

	if hook_func.IsTerminal() {
		statsLogf("tunnel write terminal: %v", err)
		ep.Stop()
		return
	}
	statsLogf("tunnel write dropped: %v", err)
	logWriteDrop(err)
}

// Stop ends the writer goroutine; further packets are dropped.
func (ep *Endpoint) Stop() {
	ep.closeOnce.Do(func() {
		if ep.done != nil {
			close(ep.done)
		}
	})
}

var (
	dropMu     sync.Mutex
	dropCount  int
	dropLast   time.Time
	dropReason string
)

// logWriteDrop reports dropped outbound packets at most once every five
// seconds, together with how many were affected.
func logWriteDrop(err error) {
	dropMu.Lock()
	defer dropMu.Unlock()
	dropCount++
	message := err.Error()
	if message != dropReason {
		dropReason = message
		dropCount = 1
		dropLast = time.Now()
		log.Printf("WritePackets: 丢弃包（隧道不可写）：%v", err)
		return
	}
	if time.Since(dropLast) < 5*time.Second {
		return
	}
	log.Printf("WritePackets: 近 5 秒丢弃 %d 个包（隧道不可写）：%v", dropCount, err)
	dropCount = 0
	dropLast = time.Now()
}

func joinPacketSlices(slices [][]byte) []byte {
	total := 0
	for _, slice := range slices {
		total += len(slice)
	}
	buf := make([]byte, total)
	offset := 0
	for _, slice := range slices {
		offset += copy(buf[offset:], slice)
	}
	return buf
}

func NewStack(client clientpkg.Client) (*Stack, error) {
	s := &Stack{}

	s.gvisorStack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		HandleLocal:        true,
	})

	s.endpoint = &Endpoint{
		client: client,
		outCh:  make(chan []byte, outboundQueueSize),
		done:   make(chan struct{}),
	}

	tcpipErr := s.gvisorStack.CreateNIC(NICID, s.endpoint)
	if tcpipErr != nil {
		return nil, errors.New(tcpipErr.String())
	}

	ip, err := client.IP()
	if err != nil {
		return nil, err
	}

	addr := tcpip.AddrFromSlice(ip)
	s.ip = addr
	protoAddr := tcpip.ProtocolAddress{
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   addr,
			PrefixLen: 32,
		},
		Protocol: ipv4.ProtocolNumber,
	}

	tcpipErr = s.gvisorStack.AddProtocolAddress(NICID, protoAddr, stack.AddressProperties{})
	if tcpipErr != nil {
		return nil, errors.New(tcpipErr.String())
	}
	clientpkg.RegisterIPUpdateHandler(client, s.updateIP)

	sOpt := tcpip.TCPSACKEnabled(true)
	s.gvisorStack.SetTransportProtocolOption(tcp.ProtocolNumber, &sOpt)
	cOpt := tcpip.CongestionControlOption("cubic")
	s.gvisorStack.SetTransportProtocolOption(tcp.ProtocolNumber, &cOpt)
	rcvOpt := tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     4096,
		Default: 65536,
		Max:     1 << 20,
	}
	s.gvisorStack.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvOpt)
	sndOpt := tcpip.TCPSendBufferSizeRangeOption{
		Min:     4096,
		Default: 65536,
		Max:     1 << 20,
	}
	s.gvisorStack.SetTransportProtocolOption(tcp.ProtocolNumber, &sndOpt)
	s.gvisorStack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: NICID})

	return s, nil
}

func (s *Stack) updateIP(ip net.IP) error {
	ip = ip.To4()
	if ip == nil {
		return errors.New("virtual IP update is not IPv4")
	}
	newAddr := tcpip.AddrFromSlice(ip)
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	if newAddr == s.ip {
		return nil
	}
	protoAddr := tcpip.ProtocolAddress{
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: newAddr, PrefixLen: 32},
		Protocol:          ipv4.ProtocolNumber,
	}
	if err := s.gvisorStack.AddProtocolAddress(NICID, protoAddr, stack.AddressProperties{}); err != nil {
		return errors.New(err.String())
	}
	if err := s.gvisorStack.RemoveAddress(NICID, s.ip); err != nil {
		_ = s.gvisorStack.RemoveAddress(NICID, newAddr)
		return errors.New(err.String())
	}
	s.ip = newAddr
	return nil
}

func (s *Stack) SetupResolve(r zcdns.LocalServer) {
	s.resolve = r
}

func (s *Stack) SetupIPPool(ipPool *ippool.IPPool[[]clientpkg.DomainResource]) {
	s.ipPool = ipPool
}

func (s *Stack) Run() {
	var connErr error
	l3Conn, connErr := s.endpoint.client.NewL3Conn()
	if connErr != nil {
		panic(connErr)
	}
	// Outbound packets are queued and written by the endpoint's own goroutine.
	s.endpoint.Start(l3Conn)
	defer s.endpoint.Stop()
	// Read from VPN server and send to gVisor stack
	buf := make([]byte, maxInboundPacketSize)
	for {
		n, err := l3Conn.Read(buf)
		if err != nil {
			if hook_func.IsTerminal() {
				return
			} else {
				panic(err)
			}
		}
		log.DebugPrintf("Recv: read %d bytes", n)
		log.DebugDumpHex(buf[:n])
		s.endpoint.recordRead(n)

		packetBuffer := makeInboundPacketBuffer(buf, n)
		s.endpoint.dispatcher.DeliverNetworkPacket(header.IPv4ProtocolNumber, packetBuffer)
		packetBuffer.DecRef()
	}
}

func makeInboundPacketBuffer(buf []byte, n int) *stack.PacketBuffer {
	return stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(buf[:n]),
	})
}
