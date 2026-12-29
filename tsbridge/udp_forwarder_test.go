package main

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeTailnet opens host loopback sockets in place of tailnet listeners.
type fakeTailnet struct {
	calls  []string // "network addr"
	conns  []*trackedPacketConn
	failOn int // fail the n-th call, counting from 1
}

type trackedPacketConn struct {
	net.PacketConn
	closed bool
}

func (c *trackedPacketConn) Close() error { c.closed = true; return c.PacketConn.Close() }

func (n *fakeTailnet) ListenPacket(network, addr string) (net.PacketConn, error) {
	n.calls = append(n.calls, network+" "+addr)
	if len(n.calls) == n.failOn {
		return nil, errors.New("port in use")
	}
	loopback := "127.0.0.1:0"
	if network == "udp6" {
		if hasIPv6Loopback() {
			loopback = "[::1]:0"
		} else {
			network = "udp4" // Good enough for tests that relay no IPv6 traffic; the others skip.
		}
	}
	pc, err := net.ListenPacket(network, loopback)
	if err != nil {
		return nil, err
	}
	conn := &trackedPacketConn{PacketConn: pc}
	n.conns = append(n.conns, conn)
	return conn, nil
}

var hasIPv6Loopback = sync.OnceValue(func() bool {
	pc, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		return false
	}
	pc.Close()
	return true
})

type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logLines) count(substr string) (n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.lines {
		if strings.Contains(line, substr) {
			n++
		}
	}
	return n
}

// startUDPTarget answers every datagram with "<sender>|<datagram>", so each socket of the forwarder is recognizable.
func startUDPTarget(t *testing.T, network, addr string) string {
	t.Helper()
	pc, err := net.ListenPacket(network, addr)
	if err != nil {
		t.Fatalf("cannot listen on %s: %v", addr, err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, udpBufferSize)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(append([]byte(from.String()+"|"), buf[:n]...), from)
		}
	}()
	return pc.LocalAddr().String()
}

func startUDPForwarder(t *testing.T, target string, configure func(*UDPForwarder)) (*UDPForwarder, net.Addr, *logLines) {
	t.Helper()
	return startUDPForwarderOn(t, nodeIP4, target, configure)
}

func startUDPForwarderOn(t *testing.T, nodeIP netip.Addr, target string, configure func(*UDPForwarder)) (*UDPForwarder, net.Addr, *logLines) {
	t.Helper()
	tailnet, logs := &fakeTailnet{}, &logLines{}
	f := NewUDPForwarder(tailnet, logs.logf)
	if configure != nil {
		configure(f)
	}
	t.Cleanup(f.Close)
	if err := f.Start([]InboundUDP{{ListenPort: 19132, Target: target}}, nodeIP); err != nil {
		t.Fatal(err)
	}
	return f, tailnet.conns[0].LocalAddr(), logs
}

func udpClient(t *testing.T, addr net.Addr) *net.UDPConn {
	t.Helper()
	conn, err := net.DialUDP("udp", nil, addr.(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// exchange sends payload and returns the forwarder's socket as seen by the target.
func exchange(t *testing.T, conn net.Conn, payload string) (source string) {
	t.Helper()
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	source, body, ok := strings.Cut(string(receive(t, conn, 5*time.Second)), "|")
	if !ok || body != payload {
		t.Fatalf("got a reply of %d bytes, which is not the answer to %.40q", len(body), payload)
	}
	return source
}

func receive(t *testing.T, conn net.Conn, timeout time.Duration) []byte {
	t.Helper()
	buf := make([]byte, udpBufferSize)
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("no reply: %v", err)
	}
	return buf[:n]
}

func (f *UDPForwarder) sessionCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sessions)
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", what)
		}
	}
}

func TestUDPForwarderRoutesRepliesToEachClient(t *testing.T) {
	v4, v6 := [2]string{"udp4", "127.0.0.1:0"}, [2]string{"udp6", "[::1]:0"}
	for _, tc := range []struct {
		name   string
		nodeIP netip.Addr
		target [2]string
	}{
		{"IPv4 to IPv4", nodeIP4, v4},
		{"IPv4 to IPv6", nodeIP4, v6},
		{"IPv6 to IPv4", nodeIP6, v4},
		{"IPv6 to IPv6", nodeIP6, v6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if (tc.nodeIP.Is6() || tc.target == v6) && !hasIPv6Loopback() {
				t.Skip("no IPv6 loopback")
			}
			f, addr, _ := startUDPForwarderOn(t, tc.nodeIP, startUDPTarget(t, tc.target[0], tc.target[1]), nil)
			if is6 := addr.(*net.UDPAddr).AddrPort().Addr().Is6(); is6 != tc.nodeIP.Is6() {
				t.Fatalf("the fake tailnet listener uses the wrong address family: %v", addr)
			}
			const clients = 20
			sources := make([]string, clients)
			conns := make([]*net.UDPConn, clients)
			for i := range conns {
				conns[i] = udpClient(t, addr)
			}
			var wg sync.WaitGroup
			for i, conn := range conns {
				wg.Go(func() {
					for round := range 20 {
						payload := fmt.Sprintf("client %d round %d", i, round)
						_, _ = conn.Write([]byte(payload))
						buf := make([]byte, 1500)
						_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
						n, err := conn.Read(buf)
						source, body, _ := strings.Cut(string(buf[:n]), "|")
						if err != nil || body != payload || (round > 0 && source != sources[i]) {
							t.Errorf("client %d: got %q via %s (previously %s), err=%v", i, body, source, sources[i], err)
							return
						}
						sources[i] = source
					}
				})
			}
			wg.Wait()
			slices.Sort(sources)
			if n := len(slices.Compact(sources)); n != clients || f.sessionCount() != clients {
				t.Fatalf("expected %d separate loopback sockets, got %d (%d sessions)", clients, n, f.sessionCount())
			}
		})
	}
}

func TestUDPForwarderKeepsDatagramBoundaries(t *testing.T) {
	_, addr, _ := startUDPForwarder(t, startUDPTarget(t, "udp4", "127.0.0.1:0"), nil)
	conn := udpClient(t, addr)
	// 65507 bytes is the largest IPv4 UDP payload; the target prepends its peer's address.
	for _, size := range []int{0, 1, 1400, 9000, 65507 - len("127.0.0.1:65535|")} {
		if runtime.GOOS == "darwin" && size > 9000 {
			continue
		}
		exchange(t, conn, string(bytes.Repeat([]byte{'x'}, size)))
	}
}

func TestUDPForwarderOpensNothingWithoutEntries(t *testing.T) {
	tailnet := &fakeTailnet{}
	f := NewUDPForwarder(tailnet, t.Logf)
	if err := f.Start(nil, nodeIP4, nodeIP6); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if len(tailnet.calls) != 0 {
		t.Fatalf("unexpected listeners: %q", tailnet.calls)
	}
}

func TestUDPForwarderListensOnEachNodeAddress(t *testing.T) {
	entries := []InboundUDP{{ListenPort: 19132, Target: "127.0.0.1:19132"}, {ListenPort: 24454, Target: "[::1]:24454"}}
	for _, tc := range []struct {
		name string
		ips  []netip.Addr
		want []string
	}{
		{"dual-stack", []netip.Addr{nodeIP4, nodeIP6}, []string{
			"udp4 100.64.0.1:19132", "udp6 [fd7a:115c:a1e0::1]:19132",
			"udp4 100.64.0.1:24454", "udp6 [fd7a:115c:a1e0::1]:24454",
		}},
		{"IPv6 only", []netip.Addr{{}, nodeIP6}, []string{"udp6 [fd7a:115c:a1e0::1]:19132", "udp6 [fd7a:115c:a1e0::1]:24454"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tailnet := &fakeTailnet{}
			f := NewUDPForwarder(tailnet, t.Logf)
			if err := f.Start(entries, tc.ips...); err != nil {
				t.Fatal(err)
			}
			f.Close()
			if !slices.Equal(tailnet.calls, tc.want) {
				t.Fatalf("got %q, want %q", tailnet.calls, tc.want)
			}
		})
	}
	if err := NewUDPForwarder(&fakeTailnet{}, t.Logf).Start(entries, netip.Addr{}, netip.Addr{}); err == nil {
		t.Fatal("expected an error for a node without addresses")
	}
}

func TestUDPForwarderStartFailureClosesOpenedListeners(t *testing.T) {
	good := InboundUDP{ListenPort: 19132, Target: "127.0.0.1:19132"}
	for name, tc := range map[string]struct {
		failOn int
		second InboundUDP
	}{
		"listener fails":      {4, InboundUDP{ListenPort: 24454, Target: "127.0.0.1:24454"}},
		"target not loopback": {0, InboundUDP{ListenPort: 24454, Target: "192.168.1.1:24454"}},
	} {
		t.Run(name, func(t *testing.T) {
			tailnet := &fakeTailnet{failOn: tc.failOn}
			f := NewUDPForwarder(tailnet, t.Logf)
			if err := f.Start([]InboundUDP{good, tc.second}, nodeIP4, nodeIP6); err == nil {
				t.Fatal("expected an error")
			}
			if len(tailnet.conns) < 2 {
				t.Fatalf("expected earlier listeners, got %d", len(tailnet.conns))
			}
			for i, conn := range tailnet.conns {
				if !conn.closed {
					t.Errorf("listener %d was left open", i)
				}
			}
			waitDone(t, "Close after a failed start", f.Close)
		})
	}
}

func TestUDPForwarderSessionLimit(t *testing.T) {
	f, addr, logs := startUDPForwarder(t, startUDPTarget(t, "udp4", "127.0.0.1:0"), func(f *UDPForwarder) { f.maxSessions = 2 })
	a, b := udpClient(t, addr), udpClient(t, addr)
	exchange(t, a, "a")
	exchange(t, b, "b")
	for range 50 {
		_, _ = udpClient(t, addr).Write([]byte("rejected"))
	}
	// Datagrams are handled in order, so once this one is answered, the others have been dropped.
	exchange(t, a, "a again")
	if n := f.sessionCount(); n != 2 {
		t.Fatalf("expected 2 sessions, got %d", n)
	}
	if n := logs.count("session limit (2) reached"); n < 1 || n > 3 {
		t.Fatalf("expected 1 to 3 rate-limited warnings, got %d", n)
	}
}

func TestUDPForwarderPerPeerSessionLimit(t *testing.T) {
	const perPeer = 3
	target := startUDPTarget(t, "udp4", "127.0.0.1:0")
	tailnet, logs := &fakeTailnet{}, &logLines{}
	f := NewUDPForwarder(tailnet, logs.logf)
	f.maxSessionsPerPeer = perPeer
	t.Cleanup(f.Close)
	if err := f.Start([]InboundUDP{{ListenPort: 19132, Target: target}, {ListenPort: 24454, Target: target}}, nodeIP4); err != nil {
		t.Fatal(err)
	}
	first, second := tailnet.conns[0].LocalAddr(), tailnet.conns[1].LocalAddr()

	// The greedy peer uses up its share on one listener, which must also bind it on the other.
	greedy := udpClient(t, first)
	exchange(t, greedy, "greedy")
	for range perPeer - 1 {
		exchange(t, udpClient(t, first), "greedy")
	}
	for range 50 {
		_, _ = udpClient(t, first).Write([]byte("rejected"))
	}
	exchange(t, greedy, "still served") // Handled in order, so the others have been dropped.
	rejected := udpClient(t, second)
	_, _ = rejected.Write([]byte("rejected"))
	if n := logs.count("per-IP session limit (3)"); n < 1 || n > 3 {
		t.Fatalf("expected 1 to 3 rate-limited warnings, got %d", n)
	}

	// Another source IP is unaffected on both listeners.
	for _, addr := range []net.Addr{first, second} {
		conn, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}, addr.(*net.UDPAddr))
		if err != nil && runtime.GOOS == "darwin" {
			t.Skipf("no second loopback address: %v", err)
		} else if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		exchange(t, conn, "other peer")
	}
	// The second listener has answered the other peer, so it has already dropped the greedy one's datagram.
	if n := f.sessionCount(); n != perPeer+2 {
		t.Fatalf("expected %d sessions, got %d", perPeer+2, n)
	}

	// Ended sessions give their share back, exactly once.
	f.mu.Lock()
	sessions := slices.Collect(maps.Values(f.sessions))
	f.mu.Unlock()
	for _, s := range sessions {
		f.remove(s) // relayReplies removes it again once its socket is closed.
	}
	exchange(t, rejected, "accepted now")
	f.Close()
	if len(f.peerSessions) != 0 {
		t.Fatalf("source IPs are still counted without sessions: %v", f.peerSessions)
	}
}

func TestUDPForwarderExpiresIdleSessions(t *testing.T) {
	const idle = 400 * time.Millisecond
	f, addr, _ := startUDPForwarder(t, startUDPTarget(t, "udp4", "127.0.0.1:0"), func(f *UDPForwarder) { f.idleTimeout = idle })
	conn := udpClient(t, addr)
	source := exchange(t, conn, "first")
	for range 6 { // Outlasts the timeout, which each datagram restarts.
		time.Sleep(idle / 4)
		if again := exchange(t, conn, "still here"); again != source {
			t.Fatalf("an active session was replaced: %s, then %s", source, again)
		}
	}
	f.mu.Lock()
	var s *udpSession
	for _, s = range f.sessions {
	}
	f.mu.Unlock()

	eventually(t, "session expiry", func() bool { return f.sessionCount() == 0 })
	eventually(t, "closing of the expired socket", func() bool {
		_, err := s.local.Write(nil)
		return errors.Is(err, net.ErrClosed)
	})
	exchange(t, conn, "back again") // The same peer endpoint gets a new session.
}

func TestUDPForwarderRepliesDoNotKeepSessionAlive(t *testing.T) {
	target, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	f, addr, _ := startUDPForwarder(t, target.LocalAddr().String(), func(f *UDPForwarder) { f.idleTimeout = 300 * time.Millisecond })
	_, _ = udpClient(t, addr).Write([]byte("hello, then gone"))
	_, session, err := target.ReadFrom(make([]byte, 100))
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "expiry despite continuous replies", func() bool {
		_, _ = target.WriteTo([]byte("tick"), session)
		return f.sessionCount() == 0
	})
}

func TestUDPForwarderCloseWithActiveSessions(t *testing.T) {
	f, addr, _ := startUDPForwarder(t, startUDPTarget(t, "udp4", "127.0.0.1:0"), nil)
	stop := make(chan struct{})
	var senders sync.WaitGroup
	conns := make([]*net.UDPConn, 10)
	for i := range conns {
		conns[i] = udpClient(t, addr)
		exchange(t, conns[i], "hello")
	}
	for _, conn := range conns {
		senders.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = conn.Write([]byte("more"))
				}
			}
		})
	}
	waitDone(t, "Close while datagrams keep arriving", func() {
		var closers sync.WaitGroup
		for range 2 {
			closers.Go(f.Close)
		}
		closers.Wait()
	})
	close(stop)
	senders.Wait()
	if n := f.sessionCount(); n != 0 {
		t.Fatalf("%d sessions left after Close", n)
	}
	if err := f.Start([]InboundUDP{{ListenPort: 1, Target: "127.0.0.1:1"}}, nodeIP4); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected ErrClosed from Start after Close, got %v", err)
	}
}

func TestUDPForwarderRecoversWhenTargetStarts(t *testing.T) {
	probe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := probe.LocalAddr().String()
	probe.Close()
	_, addr, logs := startUDPForwarder(t, target, nil)
	conn := udpClient(t, addr)
	for range 50 {
		_, _ = conn.Write([]byte("anyone?"))
		time.Sleep(time.Millisecond)
	}
	if n := logs.count("failed: "); n > 8 { // At most 3 each for sending and receiving, each followed by "[RATELIMIT] ...".
		t.Fatalf("%d warnings for an unreachable target", n)
	}
	if logs.count(conn.LocalAddr().String()) != 0 {
		t.Fatal("a peer's address was logged")
	}

	startUDPTarget(t, "udp4", target)
	eventually(t, "a reply from the started target", func() bool {
		_, _ = conn.Write([]byte("hello"))
		_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		_, err := conn.Read(make([]byte, 100))
		return err == nil
	})
}

type failingPacketConn struct {
	net.PacketConn
	mu    sync.Mutex
	reads int
}

func (c *failingPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads++
	return 0, nil, errors.New("broken")
}

type fixedListener struct{ conn net.PacketConn }

func (l fixedListener) ListenPacket(string, string) (net.PacketConn, error) { return l.conn, nil }

func TestUDPReceiveErrorsBackOff(t *testing.T) {
	inner, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn := &failingPacketConn{PacketConn: inner}
	f := NewUDPForwarder(fixedListener{conn}, nil)
	if err := f.Start([]InboundUDP{{ListenPort: 1, Target: "127.0.0.1:1"}}, nodeIP4); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	waitDone(t, "Close during backoff", f.Close)
	if conn.reads > 10 {
		t.Fatalf("receive loop retried %d times in 200ms", conn.reads)
	}
}

// stalledPacketConn blocks in WriteTo until the write deadline expires, as if the network accepted no more data.
// Like on netstack, Close does not wake it.
type stalledPacketConn struct {
	net.PacketConn
	interruptible bool // whether a new deadline applies to a WriteTo already in progress

	mu       sync.Mutex
	changed  chan struct{} // closed and replaced whenever deadline changes
	deadline time.Time
	stalled  bool
	writing  int
	attempts int
}

func (c *stalledPacketConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	close(c.changed)
	c.changed = make(chan struct{})
	return nil
}

func (c *stalledPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	if !c.stalled {
		c.mu.Unlock()
		return c.PacketConn.WriteTo(b, addr)
	}
	defer c.mu.Unlock()
	c.attempts++
	c.writing++
	defer func() { c.writing-- }()
	deadline := c.deadline
	for {
		if c.interruptible {
			deadline = c.deadline
		}
		var expired <-chan time.Time // Never fires without a deadline.
		if !deadline.IsZero() {
			if !time.Now().Before(deadline) {
				return 0, &net.OpError{Op: "write", Net: "udp", Addr: addr, Err: os.ErrDeadlineExceeded}
			}
			expired = time.After(time.Until(deadline))
		}
		changed := c.changed
		c.mu.Unlock()
		select {
		case <-expired:
		case <-changed:
		}
		c.mu.Lock()
	}
}

func (c *stalledPacketConn) state() (writing, attempts int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writing, c.attempts
}

func startStalledUDPForwarder(t *testing.T, conn *stalledPacketConn, configure func(*UDPForwarder)) (*UDPForwarder, *logLines) {
	t.Helper()
	inner, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn.PacketConn, conn.stalled, conn.changed = inner, true, make(chan struct{})
	logs := &logLines{}
	f := NewUDPForwarder(fixedListener{conn}, logs.logf)
	configure(f)
	target := startUDPTarget(t, "udp4", "127.0.0.1:0")
	if err := f.Start([]InboundUDP{{ListenPort: 1, Target: target}}, nodeIP4); err != nil {
		t.Fatal(err)
	}
	return f, logs
}

func TestUDPForwarderCloseWithStalledReplies(t *testing.T) {
	for name, tc := range map[string]struct {
		interruptible bool
		writeTimeout  time.Duration
	}{
		"interrupted by Close":           {true, time.Hour},
		"returns only when it times out": {false, udpWriteTimeout},
	} {
		t.Run(name, func(t *testing.T) {
			conn := &stalledPacketConn{interruptible: tc.interruptible}
			f, _ := startStalledUDPForwarder(t, conn, func(f *UDPForwarder) { f.writeTimeout = tc.writeTimeout })
			for range 10 {
				client := udpClient(t, conn.LocalAddr())
				for range 10 {
					_, _ = client.Write([]byte("hello"))
				}
			}
			eventually(t, "a stalled reply", func() bool {
				writing, _ := conn.state()
				return writing == 1 && f.sessionCount() == 10
			})
			start := time.Now()
			waitDone(t, "Close during a stalled reply", f.Close) // Waits for every goroutine of f.
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Errorf("Close took %v", elapsed)
			}
			if writing, _ := conn.state(); writing != 0 || f.sessionCount() != 0 {
				t.Fatalf("%d writes and %d sessions left after Close", writing, f.sessionCount())
			}
		})
	}
}

func TestUDPForwarderStalledRepliesDoNotHoldSessions(t *testing.T) {
	conn := &stalledPacketConn{interruptible: true}
	f, logs := startStalledUDPForwarder(t, conn, func(f *UDPForwarder) {
		f.writeTimeout = time.Hour
		f.idleTimeout = 300 * time.Millisecond
	})
	t.Cleanup(f.Close)
	client := udpClient(t, conn.LocalAddr())
	eventually(t, "a full reply queue", func() bool {
		for range 50 {
			_, _ = client.Write([]byte("hello"))
		}
		return logs.count("too many replies waiting") > 0
	})
	eventually(t, "session expiry during a stalled reply", func() bool { return f.sessionCount() == 0 })
	if writing, attempts := conn.state(); writing != 1 || attempts != 1 {
		t.Fatalf("expected a single stalled write, got %d of %d", writing, attempts)
	}
	if n := logs.count("too many replies waiting"); n > 4 { // At most 3, followed by "[RATELIMIT] ...".
		t.Fatalf("%d warnings about a full queue", n)
	}
}

func TestUDPForwarderRecoversFromStalledReplies(t *testing.T) {
	conn := &stalledPacketConn{}
	f, logs := startStalledUDPForwarder(t, conn, func(f *UDPForwarder) { f.writeTimeout = 100 * time.Millisecond })
	t.Cleanup(f.Close)
	client := udpClient(t, conn.LocalAddr())
	for range 20 {
		_, _ = client.Write([]byte("stale"))
	}
	eventually(t, "a timed out reply", func() bool { return logs.count("replying timed out") > 0 })
	if logs.count(client.LocalAddr().String()) != 0 {
		t.Fatal("a peer's address was logged")
	}
	// Once the queue is empty and nothing is being written, no stale reply can precede the next one.
	l := f.listeners[0]
	eventually(t, "discarding of stale replies", func() bool {
		writing, _ := conn.state()
		return writing == 0 && len(l.replies) == 0
	})
	conn.mu.Lock()
	conn.stalled = false
	conn.mu.Unlock()
	exchange(t, client, "fresh")
}
