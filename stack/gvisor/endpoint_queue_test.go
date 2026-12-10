package gvisor

import (
	"io"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// gateConn blocks every Write until the gate closes, then records the payloads
// in call order. It stands in for a tunnel whose socket buffer is full.
type gateConn struct {
	gate    chan struct{}
	written chan []byte
}

func newGateConn() *gateConn {
	return &gateConn{gate: make(chan struct{}), written: make(chan []byte, 64)}
}

func (c *gateConn) Write(p []byte) (int, error) {
	<-c.gate
	c.written <- append([]byte(nil), p...)
	return len(p), nil
}

func (c *gateConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *gateConn) Close() error             { return nil }

func newQueueEndpoint(conn io.ReadWriteCloser) *Endpoint {
	ep := &Endpoint{outCh: make(chan []byte, outboundQueueSize), done: make(chan struct{})}
	ep.Start(conn)
	return ep
}

func writePackets(ep *Endpoint, payloads ...[]byte) int {
	var list stack.PacketBufferList
	for _, payload := range payloads {
		packet := makeInboundPacketBuffer(payload, len(payload))
		list.PushBack(packet)
	}
	n, err := ep.WritePackets(list)
	if err != nil {
		panic(err)
	}
	for _, packet := range list.AsSlice() {
		packet.DecRef()
	}
	return n
}

// The stats probe counts what the writer and the read loop actually moved, so
// a five-second report can tell "the tunnel is slow" from "packets never
// arrived".
func TestTunnelCountersRecordRates(t *testing.T) {
	ep := &Endpoint{outCh: make(chan []byte, 4), done: make(chan struct{})}
	ep.stats.Store(true)
	ep.recordWrite(1400, 2*time.Millisecond)
	ep.recordWrite(1400, 5*time.Millisecond)
	ep.recordRead(1500)

	c := &ep.counters
	if got := c.upPackets.Load(); got != 2 {
		t.Fatalf("upPackets = %d, want 2", got)
	}
	if got := c.upBytes.Load(); got != 2800 {
		t.Fatalf("upBytes = %d, want 2800", got)
	}
	if got := time.Duration(c.blockMax.Load()); got != 5*time.Millisecond {
		t.Fatalf("blockMax = %s, want 5ms", got)
	}
	if got := c.downBytes.Load(); got != 1500 {
		t.Fatalf("downBytes = %d, want 1500", got)
	}
	if got := byteRate(1024*100, 1); got != "100.0 KB" {
		t.Fatalf("byteRate = %q", got)
	}
}

// A blocked tunnel write must not stall WritePackets: it runs on the sending
// gVisor endpoint's lock, so blocking there also freezes ACK processing.
func TestWritePacketsDoesNotBlockOnTunnelWrite(t *testing.T) {
	conn := newGateConn()
	ep := newQueueEndpoint(conn)
	defer ep.Stop()

	done := make(chan int, 1)
	go func() { done <- writePackets(ep, []byte{0x45, 0x00, 0x00, 0x01}) }()

	select {
	case n := <-done:
		if n != 1 {
			t.Fatalf("WritePackets reported %d packets, want 1", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WritePackets blocked on the tunnel write")
	}
	close(conn.gate)
	select {
	case got := <-conn.written:
		if len(got) != 4 || got[0] != 0x45 {
			t.Fatalf("tunnel received % X, want the queued packet", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queued packet never reached the tunnel")
	}
}

// The queue must preserve packet order: out-of-order IPv4 packets would be
// dropped by the peer's TCP stack.
func TestQueuedPacketsKeepOrder(t *testing.T) {
	conn := newGateConn()
	ep := newQueueEndpoint(conn)
	defer ep.Stop()

	want := [][]byte{{0x45, 1}, {0x45, 2}, {0x45, 3}}
	writePackets(ep, want...)
	close(conn.gate)
	for i := range want {
		select {
		case got := <-conn.written:
			if len(got) != 2 || got[1] != want[i][1] {
				t.Fatalf("write %d = % X, want % X", i, got, want[i])
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("packet %d never reached the tunnel", i)
		}
	}
}

// After Stop the endpoint drops packets instead of blocking on a queue nobody
// drains.
func TestStopDropsPackets(t *testing.T) {
	conn := newGateConn()
	ep := newQueueEndpoint(conn)
	ep.Stop()

	done := make(chan struct{})
	go func() {
		writePackets(ep, []byte{0x45, 0x00, 0x00, 0x01})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("WritePackets blocked after Stop")
	}
}

// Packets handed over before Start has a tunnel are dropped, matching the old
// inline behaviour where a nil tunnel connection skipped them.
func TestWritePacketsBeforeStartDrops(t *testing.T) {
	ep := &Endpoint{outCh: make(chan []byte, outboundQueueSize), done: make(chan struct{})}
	if n := writePackets(ep, []byte{0x45}); n != 1 {
		t.Fatalf("WritePackets reported %d packets, want 1", n)
	}
	if len(ep.outCh) != 0 {
		t.Fatalf("queued %d packets before Start, want 0", len(ep.outCh))
	}
}

// When the queue is full, WritePackets blocks: that is deliberate backpressure,
// not a deadlock. The writer must drain it and every packet must still arrive in
// order, and closing the endpoint must release a blocked WritePackets.
func TestFullQueueAppliesBackpressureThenDrains(t *testing.T) {
	conn := newGateConn()
	ep := &Endpoint{outCh: make(chan []byte, 4), done: make(chan struct{})}
	ep.Start(conn)
	defer ep.Stop()

	// Fill the queue and then block on the next packet.
	done := make(chan int, 1)
	go func() {
		total := 0
		for i := 0; i < 8; i++ {
			total += writePackets(ep, []byte{0x45, byte(i)})
		}
		done <- total
	}()

	select {
	case <-done:
		t.Fatal("WritePackets never applied backpressure with a full queue")
	case <-time.After(50 * time.Millisecond):
	}

	close(conn.gate)
	select {
	case total := <-done:
		if total != 8 {
			t.Fatalf("WritePackets reported %d packets, want 8", total)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("draining the queue did not release the blocked WritePackets")
	}
	for i := 0; i < 8; i++ {
		select {
		case got := <-conn.written:
			if len(got) != 2 || got[1] != byte(i) {
				t.Fatalf("packet %d = % X, want in-order delivery", i, got)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("packet %d never reached the tunnel", i)
		}
	}
}

// Stop must release a WritePackets blocked on a full queue, otherwise closing
// the session would hang the gVisor caller.
func TestStopReleasesBlockedWritePackets(t *testing.T) {
	conn := newGateConn()
	ep := &Endpoint{outCh: make(chan []byte, 1), done: make(chan struct{})}
	ep.Start(conn)

	done := make(chan struct{})
	go func() {
		for i := 0; i < 4; i++ {
			writePackets(ep, []byte{0x45, byte(i)})
		}
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	ep.Stop()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not release a WritePackets blocked on a full queue")
	}
}

// blockingConn blocks in Write until released, so the writer goroutine can be
// observed while it is inside a tunnel write.
type blockingConn struct {
	release chan struct{}
	entered chan struct{}
	once    sync.Once
}

func (c *blockingConn) Write(p []byte) (int, error) {
	c.once.Do(func() { close(c.entered) })
	<-c.release
	return len(p), nil
}

func (c *blockingConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *blockingConn) Close() error             { return nil }

// Stop cannot interrupt a write that is already inside the tunnel: the writer
// exits once that write returns, which the owner guarantees by closing the
// tunnel connection. This documents the actual contract instead of claiming
// Stop kills the goroutine.
func TestStopWaitsForInFlightWriteThenWriterExits(t *testing.T) {
	conn := &blockingConn{release: make(chan struct{}), entered: make(chan struct{})}
	ep := &Endpoint{outCh: make(chan []byte, 4), done: make(chan struct{})}
	ep.Start(conn)
	writerDone := ep.writerDone

	writePackets(ep, []byte{0x45, 0x00, 0x00, 0x01})
	select {
	case <-conn.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("writer never entered the tunnel write")
	}

	ep.Stop()
	select {
	case <-writerDone:
		t.Fatal("writer exited while still inside a tunnel write")
	case <-time.After(50 * time.Millisecond):
	}

	// The owner closes the tunnel connection; that releases the write and the
	// writer must then exit instead of picking up more packets.
	close(conn.release)
	select {
	case <-writerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("writer did not exit after Stop and the write returned")
	}

	// Packets enqueued after Stop are dropped, not written.
	if n := writePackets(ep, []byte{0x45, 0x00, 0x00, 0x02}); n != 1 {
		t.Fatalf("WritePackets reported %d packets, want 1", n)
	}
	if len(ep.outCh) != 0 {
		t.Fatalf("%d packets queued after Stop, want 0", len(ep.outCh))
	}
}

// recordingConn blocks the first Write until released and counts every write it
// receives afterwards.
type recordingConn struct {
	release  chan struct{}
	entered  chan struct{}
	mu       sync.Mutex
	writes   int
	released sync.Once
}

func (c *recordingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes++
	first := c.writes == 1
	c.mu.Unlock()
	if first {
		close(c.entered)
		<-c.release
	}
	return len(p), nil
}

func (c *recordingConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *recordingConn) Close() error             { return nil }

func (c *recordingConn) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writes
}

// Stop must win over a backlog: once the in-flight write returns, the writer
// exits instead of starting another tunnel write. A select with both the done
// channel and a queued packet ready picks at random, so this needs an explicit
// re-check after dequeueing.
func TestStopWinsOverBacklog(t *testing.T) {
	// Repeat: the racy shape only shows up on some schedules.
	for trial := 0; trial < 64; trial++ {
		conn := &recordingConn{release: make(chan struct{}), entered: make(chan struct{})}
		ep := &Endpoint{outCh: make(chan []byte, 8), done: make(chan struct{})}
		ep.Start(conn)
		writerDone := ep.writerDone

		// First packet enters the tunnel write and blocks.
		writePackets(ep, []byte{0x45, 0x00, 0x00, 0x01})
		select {
		case <-conn.entered:
		case <-time.After(2 * time.Second):
			t.Fatalf("trial %d: writer never entered the tunnel write", trial)
		}
		// A backlog builds up while that write is blocked.
		writePackets(ep, []byte{0x45, 0x00, 0x00, 0x02}, []byte{0x45, 0x00, 0x00, 0x03})
		if len(ep.outCh) == 0 {
			t.Fatalf("trial %d: backlog is empty, the test would not cover the race", trial)
		}

		ep.Stop()
		close(conn.release)

		select {
		case <-writerDone:
		case <-time.After(2 * time.Second):
			t.Fatalf("trial %d: writer did not exit", trial)
		}
		if got := conn.count(); got != 1 {
			t.Fatalf("trial %d: writer sent %d packets after Stop, want only the in-flight one", trial, got)
		}
	}
}
