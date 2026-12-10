package atrust

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/mythologyli/zju-connect/internal/zctcpip"
)

// getOrCreate runs on the upload hot path, so the expiry walk must not run once
// per packet: it visits every conntrack while holding the table lock.
func TestConntrackSweepIsThrottled(t *testing.T) {
	base := time.Now()
	now := base
	m := newConntrackMgr()
	m.now = func() time.Time { return now }

	m.getOrCreate("a", "app", "group")
	afterFirstSweep := m.nextSweep
	if afterFirstSweep.IsZero() {
		t.Fatal("first getOrCreate did not schedule a sweep")
	}

	now = base.Add(10 * time.Millisecond)
	m.getOrCreate("b", "app", "group")
	if m.nextSweep != afterFirstSweep {
		t.Fatal("getOrCreate swept again inside the interval")
	}

	now = base.Add(defaultConntrackTTL + time.Second)
	m.getOrCreate("c", "app", "group")
	if m.getByKey("a") != nil || m.getByKey("b") != nil {
		t.Fatal("expired conntracks survived the sweep")
	}
}

func TestConntrackSweepHonoursInjectedNow(t *testing.T) {
	now := time.Now()
	m := newConntrackMgr()
	m.ttl = time.Second
	m.now = func() time.Time { return now }

	m.getOrCreate("a", "app", "group")
	now = now.Add(2 * time.Second)
	m.removeExpired()
	if m.getByKey("a") != nil {
		t.Fatal("removeExpired kept a conntrack past its TTL")
	}
}

// The key is an internal map key, but its text is part of the conntrack
// identity used by tests and logs: keep it byte-identical to the previous
// fmt.Sprintf form while dropping the allocations.
func TestConnTrackKeyMatchesLegacyFormat(t *testing.T) {
	cases := []packetMeta{
		{
			atype: 4, proto: int(zctcpip.TCP),
			srcIP: net.IPv4(192, 0, 2, 1), dstIP: net.IPv4(198, 51, 100, 7),
			srcPort: 12345, dstPort: 443,
		},
		{
			atype: 4, proto: int(zctcpip.UDP),
			srcIP: net.ParseIP("2001:db8::1"), dstIP: net.ParseIP("2001:db8::2"),
			srcPort: 53, dstPort: 5353,
		},
		{
			atype: 4, proto: int(zctcpip.ICMP),
			srcIP: net.IPv4(10, 0, 0, 1), dstIP: net.IPv4(10, 0, 0, 2),
		},
	}
	for _, meta := range cases {
		want := fmt.Sprintf("%d:%d:%s:%d-%s:%d", meta.atype, meta.proto,
			meta.srcIP.String(), meta.srcPort, meta.dstIP.String(), meta.dstPort)
		if got := connTrackKey(meta); got != want {
			t.Fatalf("connTrackKey = %q, want %q", got, want)
		}
	}

	meta := cases[0]
	if allocs := testing.AllocsPerRun(100, func() { connTrackKey(meta) }); allocs > 1 {
		t.Fatalf("connTrackKey allocates %.1f times per packet, want at most 1", allocs)
	}
}

// Batched uplink keeps packet order and only merges packets that share a
// connect token, because the token is per frame.
func TestBatchedUplinkCoalescesByToken(t *testing.T) {
	frames := make(chan []byte, 8)
	conn := &l3TunnelConn{
		closeCh: make(chan struct{}),
		outQ:    make(chan dataRequest, 8),
		writeFrameHook: func(data []byte) error {
			frames <- append([]byte(nil), data...)
			return nil
		},
	}
	shared, other := makeUDPPacket(1000, 2000), makeUDPPacket(3000, 4000)
	conn.outQ <- dataRequest{token: "token-a", pkt: shared}
	conn.outQ <- dataRequest{token: "token-a", pkt: shared}
	conn.outQ <- dataRequest{token: "token-b", pkt: other}
	go conn.dataWriteLoop()
	defer close(conn.closeCh)

	first := <-frames
	packets, err := parseDataPayload(first[2:])
	if err != nil {
		t.Fatalf("first frame does not parse: %v", err)
	}
	if len(packets) != 2 {
		t.Fatalf("first frame carried %d packets, want 2", len(packets))
	}

	second := <-frames
	packets, err = parseDataPayload(second[2:])
	if err != nil {
		t.Fatalf("second frame does not parse: %v", err)
	}
	if len(packets) != 1 {
		t.Fatalf("second frame carried %d packets, want 1", len(packets))
	}
	if string(packets[0]) != string(other) {
		t.Fatalf("second frame carried the wrong packet")
	}

	select {
	case extra := <-frames:
		t.Fatalf("unexpected third frame of %d bytes", len(extra))
	case <-time.After(50 * time.Millisecond):
	}
}

// The batch queue must own the packet it holds. Callers hand over a buffer they
// reuse for the next read (the TUN read loop does), so retaining the caller's
// slice would let a later packet overwrite a queued one and pair the wrong
// payload with a connect token.
func TestBatchedUplinkOwnsQueuedPacket(t *testing.T) {
	frames := make(chan []byte, 8)
	manager := newConntrackMgr()
	conn := &l3TunnelConn{
		closeCh:      make(chan struct{}),
		outQ:         make(chan dataRequest, 8),
		conntrackMgr: manager,
		writeFrameHook: func(data []byte) error {
			frames <- append([]byte(nil), data...)
			return nil
		},
	}
	packet := makeUDPPacket(1000, 2000)
	meta, err := buildPacketMeta(zctcpip.IPv4Packet(packet))
	if err != nil {
		t.Fatal(err)
	}
	ct := manager.getOrCreate(connTrackKey(meta), "app", "group")
	manager.completeAuth(ct.authID, "connect-token", nil)

	if err := conn.writeAuthenticatedPacket(ct, meta, "app", "group", "connect-token", packet); err != nil {
		t.Fatal(err)
	}
	// Reuse the caller's buffer exactly as the read loop would.
	zctcpip.UDPPacket(zctcpip.IPv4Packet(packet).Payload()).SetDestinationPort(4000)

	go conn.dataWriteLoop()
	defer close(conn.closeCh)

	frame := <-frames
	packets, err := parseDataPayload(frame[2:])
	if err != nil {
		t.Fatalf("frame does not parse: %v", err)
	}
	if len(packets) != 1 {
		t.Fatalf("frame carried %d packets, want 1", len(packets))
	}
	if port := zctcpip.UDPPacket(zctcpip.IPv4Packet(packets[0]).Payload()).DestinationPort(); port != 2000 {
		t.Fatalf("queued packet was overwritten: destination port %d, want 2000", port)
	}
}

// The frame's packet count is one byte, so a batch must never exceed 255
// packets even when the byte budget allows more small ones.
func TestBatchedUplinkCapsPacketCount(t *testing.T) {
	frames := make(chan []byte, 8)
	conn := &l3TunnelConn{
		closeCh: make(chan struct{}),
		outQ:    make(chan dataRequest, 600),
		writeFrameHook: func(data []byte) error {
			frames <- append([]byte(nil), data...)
			return nil
		},
	}
	for i := 0; i < 256; i++ {
		conn.outQ <- dataRequest{token: "token", pkt: makeUDPPacket(1000, uint16(2000+i))}
	}
	go conn.dataWriteLoop()
	defer close(conn.closeCh)

	var seen int
	for seen < 256 {
		select {
		case frame := <-frames:
			packets, err := parseDataPayload(frame[2:])
			if err != nil {
				t.Fatalf("frame does not parse: %v", err)
			}
			if len(packets) > batchMaxPackets {
				t.Fatalf("frame carried %d packets, limit is %d", len(packets), batchMaxPackets)
			}
			seen += len(packets)
		case <-time.After(2 * time.Second):
			t.Fatalf("only %d of 256 packets were written", seen)
		}
	}
	if seen != 256 {
		t.Fatalf("wrote %d packets, want 256", seen)
	}
}

// A 255-packet batch is the largest that still encodes correctly.
func TestGetDataPayloadBatchRoundTripsAtLimit(t *testing.T) {
	packets := make([][]byte, batchMaxPackets)
	for i := range packets {
		packets[i] = makeUDPPacket(1000, uint16(2000+i))
	}
	frame, err := getDataPayloadBatch("token", packets)
	if err != nil {
		t.Fatalf("getDataPayloadBatch at the limit: %v", err)
	}
	defer putDataPayload(frame)
	parsed, err := parseDataPayload(frame.payload[2:])
	if err != nil {
		t.Fatalf("parseDataPayload: %v", err)
	}
	if len(parsed) != batchMaxPackets {
		t.Fatalf("round-tripped %d packets, want %d", len(parsed), batchMaxPackets)
	}

	// An oversized batch is rejected rather than truncated: a short frame would
	// drop packets the caller believed were sent.
	overflow := append(packets, makeUDPPacket(1000, 9999))
	if _, err := getDataPayloadBatch("token", overflow); err == nil {
		t.Fatal("oversized batch was accepted, want a rejection")
	}
	if _, err := getDataPayloadBatch("token", nil); err == nil {
		t.Fatal("empty batch was accepted, want a rejection")
	}
}
