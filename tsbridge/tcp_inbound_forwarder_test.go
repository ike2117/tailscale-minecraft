package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeTCPTailnet opens host loopback TCP listeners in place of tailnet listeners.
type fakeTCPTailnet struct {
	calls     []string // "network addr"
	listeners []*trackedTCPListener
	failOn    int // fail the n-th call, counting from 1
}

type trackedTCPListener struct {
	net.Listener
	closed atomic.Bool
}

func (l *trackedTCPListener) Close() error {
	l.closed.Store(true)
	return l.Listener.Close()
}

func (n *fakeTCPTailnet) Listen(network, addr string) (net.Listener, error) {
	n.calls = append(n.calls, network+" "+addr)
	if len(n.calls) == n.failOn {
		return nil, errors.New("port in use")
	}
	loopback := "127.0.0.1:0"
	if network == "tcp6" {
		if hasIPv6TCPLoopback() {
			loopback = "[::1]:0"
		} else {
			network = "tcp4" // Good enough for tests that relay no IPv6 traffic; the others skip.
		}
	}
	ln, err := net.Listen(network, loopback)
	if err != nil {
		return nil, err
	}
	tracked := &trackedTCPListener{Listener: ln}
	n.listeners = append(n.listeners, tracked)
	return tracked, nil
}

var hasIPv6TCPLoopback = sync.OnceValue(func() bool {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return false
	}
	ln.Close()
	return true
})

// startTCPEchoTarget echoes all bytes back and closes cleanly on EOF.
func startTCPEchoTarget(t *testing.T, network, addr string) string {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Fatalf("cannot listen on %s: %v", addr, err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// startTCPHoldTarget holds accepted connections open until the client closes or the test ends.
func startTCPHoldTarget(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	closeAllConns := func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}
	t.Cleanup(closeAllConns)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			go func(conn net.Conn) {
				defer conn.Close()
				// Send a banner so callers know the relay is established, then echo.
				_, _ = conn.Write([]byte("OK"))
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), closeAllConns
}

func (f *TCPInboundForwarder) activeConnCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.conns)
}

func (f *TCPInboundForwarder) peerMapLen() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.peerConns)
}

// tcpRoundTrip sends payload, half-closes, and requires it to be echoed back. It returns an error instead of failing
// the test, so it can also be used outside the test goroutine.
func tcpRoundTrip(network, addr, payload string) error {
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.Dial(network, addr)
	if err != nil {
		return fmt.Errorf("dial %s: %w", addr, err)
	}
	defer conn.Close()
	// A relay that loses the half-close would otherwise stall ReadAll forever.
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return fmt.Errorf("SetDeadline: %w", err)
	}
	if _, err := conn.Write([]byte(payload)); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		return fmt.Errorf("CloseWrite: %w", err)
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		return fmt.Errorf("read: %w", err)
	}
	if string(got) != payload {
		return fmt.Errorf("got %q, want %q", got, payload)
	}
	return nil
}

func dialHoldConn(t *testing.T, addr string, localIP net.IP) net.Conn {
	t.Helper()
	d := net.Dialer{Timeout: 5 * time.Second}
	if localIP != nil {
		d.LocalAddr = &net.TCPAddr{IP: localIP}
	}
	conn, err := d.Dial("tcp4", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "OK" {
		t.Fatalf("expected OK banner, got %q err=%v", string(buf), err)
	}
	_ = conn.SetReadDeadline(time.Time{})
	return conn
}

// expectClosed requires conn to end without data; a connection that is merely silent fails the test.
func expectClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := conn.Read(make([]byte, 2))
	var netErr net.Error
	if n > 0 || err == nil || errors.As(err, &netErr) && netErr.Timeout() {
		t.Fatalf("expected the connection to be closed, got %d bytes, err=%v", n, err)
	}
}

func expectRejectedConn(t *testing.T, addr string, localIP net.IP) {
	t.Helper()
	d := net.Dialer{Timeout: 5 * time.Second}
	if localIP != nil {
		d.LocalAddr = &net.TCPAddr{IP: localIP}
	}
	conn, err := d.Dial("tcp4", addr)
	if err != nil {
		return // rejected before accept completed
	}
	defer conn.Close()
	expectClosed(t, conn)
}

func TestTCPInboundForwarderAddressFamilyCombos(t *testing.T) {
	v4, v6 := [2]string{"tcp4", "127.0.0.1:0"}, [2]string{"tcp6", "[::1]:0"}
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
			if (tc.nodeIP.Is6() || tc.target == v6) && !hasIPv6TCPLoopback() {
				t.Skip("no IPv6 loopback")
			}
			targetAddr := startTCPEchoTarget(t, tc.target[0], tc.target[1])
			tailnet := &fakeTCPTailnet{}
			f := NewTCPInboundForwarder(tailnet, t.Logf)
			t.Cleanup(f.Close)
			if err := f.Start([]InboundTCP{{ListenPort: 19132, Target: targetAddr}}, tc.nodeIP); err != nil {
				t.Fatal(err)
			}
			listenAddr := tailnet.listeners[0].Addr()
			if is6 := listenAddr.(*net.TCPAddr).AddrPort().Addr().Is6(); is6 != tc.nodeIP.Is6() {
				t.Fatalf("fake tailnet listener uses wrong address family: %v", listenAddr)
			}
			dialNet := "tcp4"
			if tc.nodeIP.Is6() {
				dialNet = "tcp6"
			}
			const clients = 10
			errs := make(chan error, clients)
			for i := range clients {
				go func() {
					errs <- tcpRoundTrip(dialNet, listenAddr.String(), fmt.Sprintf("nethernet-signal-%d", i))
				}()
			}
			for range clients {
				if err := <-errs; err != nil {
					t.Error(err)
				}
			}
			eventually(t, "all connections released", func() bool {
				return f.activeConnCount() == 0 && f.peerMapLen() == 0
			})
		})
	}
}

func TestTCPInboundForwarderOpensNothingWithoutEntries(t *testing.T) {
	tailnet := &fakeTCPTailnet{}
	f := NewTCPInboundForwarder(tailnet, t.Logf)
	if err := f.Start(nil, nodeIP4, nodeIP6); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if len(tailnet.calls) != 0 {
		t.Fatalf("unexpected listeners: %q", tailnet.calls)
	}
}

func TestTCPInboundForwarderListensOnEachNodeAddress(t *testing.T) {
	entries := []InboundTCP{
		{ListenPort: 19132, Target: "127.0.0.1:19132"},
		{ListenPort: 25565, Target: "[::1]:25565"},
	}
	for _, tc := range []struct {
		name string
		ips  []netip.Addr
		want []string
	}{
		{"dual-stack", []netip.Addr{nodeIP4, nodeIP6}, []string{
			"tcp4 100.64.0.1:19132", "tcp6 [fd7a:115c:a1e0::1]:19132",
			"tcp4 100.64.0.1:25565", "tcp6 [fd7a:115c:a1e0::1]:25565",
		}},
		{"IPv6 only", []netip.Addr{{}, nodeIP6}, []string{
			"tcp6 [fd7a:115c:a1e0::1]:19132", "tcp6 [fd7a:115c:a1e0::1]:25565",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tailnet := &fakeTCPTailnet{}
			f := NewTCPInboundForwarder(tailnet, t.Logf)
			if err := f.Start(entries, tc.ips...); err != nil {
				t.Fatal(err)
			}
			f.Close()
			if !slices.Equal(tailnet.calls, tc.want) {
				t.Fatalf("got %q, want %q", tailnet.calls, tc.want)
			}
		})
	}
	if err := NewTCPInboundForwarder(&fakeTCPTailnet{}, t.Logf).Start(entries, netip.Addr{}, netip.Addr{}); err == nil {
		t.Fatal("expected error for node without addresses")
	}
}

func TestTCPInboundForwarderStartFailureClosesOpenedListeners(t *testing.T) {
	good := InboundTCP{ListenPort: 19132, Target: "127.0.0.1:19132"}
	for name, tc := range map[string]struct {
		failOn int
		second InboundTCP
	}{
		"listener fails":      {4, InboundTCP{ListenPort: 25565, Target: "127.0.0.1:25565"}},
		"target not loopback": {0, InboundTCP{ListenPort: 25565, Target: "192.168.1.1:25565"}},
	} {
		t.Run(name, func(t *testing.T) {
			tailnet := &fakeTCPTailnet{failOn: tc.failOn}
			f := NewTCPInboundForwarder(tailnet, t.Logf)
			if err := f.Start([]InboundTCP{good, tc.second}, nodeIP4, nodeIP6); err == nil {
				t.Fatal("expected an error")
			}
			if len(tailnet.listeners) < 2 {
				t.Fatalf("expected earlier listeners, got %d", len(tailnet.listeners))
			}
			for i, ln := range tailnet.listeners {
				if !ln.closed.Load() {
					t.Errorf("listener %d was left open", i)
				}
			}
			waitDone(t, "Close after failed start", f.Close)
		})
	}
}

func TestTCPInboundForwarderPerPeerLimitIsolatesPeersAndReleasesCapacity(t *testing.T) {
	const perPeer = 2
	target, _ := startTCPHoldTarget(t)
	tailnet, logs := &fakeTCPTailnet{}, &logLines{}
	f := NewTCPInboundForwarder(tailnet, logs.logf)
	f.maxPerPeer = perPeer
	t.Cleanup(f.Close)
	if err := f.Start([]InboundTCP{
		{ListenPort: 19132, Target: target},
		{ListenPort: 25565, Target: target},
	}, nodeIP4); err != nil {
		t.Fatal(err)
	}
	first, second := tailnet.listeners[0].Addr().String(), tailnet.listeners[1].Addr().String()

	// Noisy peer exhausts its per-IP cap on the first listener, which also blocks it on the second.
	held1 := dialHoldConn(t, first, net.IPv4(127, 0, 0, 1))
	held2 := dialHoldConn(t, first, net.IPv4(127, 0, 0, 1))
	expectRejectedConn(t, first, net.IPv4(127, 0, 0, 1))
	expectRejectedConn(t, second, net.IPv4(127, 0, 0, 1))
	if n := logs.count("per-IP connection limit (2)"); n < 1 || n > 3 {
		t.Fatalf("expected 1 to 3 rate-limited warnings, got %d", n)
	}
	if logs.count(held1.LocalAddr().String()) != 0 || logs.count(held2.LocalAddr().String()) != 0 {
		t.Fatal("a peer's address was logged")
	}

	// Another source IP is unaffected on both listeners.
	otherIP := net.IPv4(127, 0, 0, 2)
	d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: otherIP}}
	probe, err := d.Dial("tcp4", first)
	if err != nil && runtime.GOOS == "darwin" {
		t.Skipf("no second loopback address: %v", err)
	} else if err != nil {
		t.Fatalf("dial from 127.0.0.2 failed: %v", err)
	}
	_ = probe.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(probe, buf); err != nil || string(buf) != "OK" {
		t.Fatalf("other peer did not get OK banner: %q err=%v", string(buf), err)
	}
	other2 := dialHoldConn(t, second, otherIP)

	if n := f.activeConnCount(); n != perPeer+2 {
		t.Fatalf("expected %d active conns, got %d", perPeer+2, n)
	}

	// Closing one connection from the first peer frees capacity for a new connection.
	_ = held1.Close()
	eventually(t, "released slot", func() bool { return f.activeConnCount() == perPeer+1 })
	replacement := dialHoldConn(t, second, net.IPv4(127, 0, 0, 1))

	// Double-release guard: calling release manually on an active conn must not underflow when handleConn also exits.
	f.mu.Lock()
	var sample *inboundTCPConn
	for tc := range f.conns {
		sample = tc
		break
	}
	f.mu.Unlock()
	f.release(sample)

	_ = held2.Close()
	_ = probe.Close()
	_ = other2.Close()
	_ = replacement.Close()
	eventually(t, "all connections drained", func() bool {
		return f.activeConnCount() == 0 && f.peerMapLen() == 0
	})
}

// syntheticPeerListener delivers pipe connections with explicit peer IP addresses so global-cap and
// per-IP tests do not depend on OS loopback aliases.
type syntheticPeerListener struct {
	addr   net.Addr
	accept chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newSyntheticPeerListener() *syntheticPeerListener {
	return &syntheticPeerListener{
		addr:   &net.TCPAddr{IP: net.IPv4(100, 64, 0, 1), Port: 19132},
		accept: make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

func (l *syntheticPeerListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.accept:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *syntheticPeerListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *syntheticPeerListener) Addr() net.Addr { return l.addr }

type peerAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *peerAddrConn) RemoteAddr() net.Addr { return c.remote }

type fixedTCPListener struct{ ln net.Listener }

func (l fixedTCPListener) Listen(string, string) (net.Listener, error) { return l.ln, nil }

func TestTCPInboundForwarderGlobalCapAcrossDistinctPeers(t *testing.T) {
	target, _ := startTCPHoldTarget(t)
	ln := newSyntheticPeerListener()
	logs := &logLines{}
	f := NewTCPInboundForwarder(fixedTCPListener{ln}, logs.logf)
	f.maxConns = 3
	f.maxPerPeer = 32
	t.Cleanup(f.Close)
	if err := f.Start([]InboundTCP{{ListenPort: 19132, Target: target}}, nodeIP4); err != nil {
		t.Fatal(err)
	}

	openPeer := func(octet byte) net.Conn {
		client, server := net.Pipe()
		ln.accept <- &peerAddrConn{Conn: server, remote: &net.TCPAddr{IP: net.IPv4(100, 64, 0, octet), Port: 40000}}
		return client
	}

	var kept []net.Conn
	for i := byte(10); i < 13; i++ {
		c := openPeer(i)
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 2)
		if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "OK" {
			t.Fatalf("peer %d: expected OK, got %q err=%v", i, string(buf), err)
		}
		kept = append(kept, c)
	}

	// Fourth distinct peer hits the global cap and is closed immediately without reaching the target.
	rejected := openPeer(99)
	expectClosed(t, rejected)
	rejected.Close()

	if n := logs.count("connection limit (3) reached"); n < 1 {
		t.Fatalf("expected global cap warning, got %d", n)
	}
	if logs.count("100.64.0.99") != 0 {
		t.Fatal("rejected peer's IP was logged")
	}

	// Closing one peer frees capacity for another.
	kept[0].Close()
	eventually(t, "one global slot freed", func() bool { return f.activeConnCount() == 2 })
	admitted := openPeer(100)
	_ = admitted.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(admitted, buf); err != nil || string(buf) != "OK" {
		t.Fatalf("peer 100 after release: expected OK, got %q err=%v", string(buf), err)
	}
	admitted.Close()
	for _, c := range kept[1:] {
		c.Close()
	}
	eventually(t, "all connections freed", func() bool {
		return f.activeConnCount() == 0 && f.peerMapLen() == 0
	})
}

func TestTCPInboundForwarderCloseWithActiveConnections(t *testing.T) {
	target, _ := startTCPHoldTarget(t)
	tailnet := &fakeTCPTailnet{}
	f := NewTCPInboundForwarder(tailnet, t.Logf)
	if err := f.Start([]InboundTCP{{ListenPort: 19132, Target: target}}, nodeIP4); err != nil {
		t.Fatal(err)
	}
	addr := tailnet.listeners[0].Addr().String()

	conns := make([]net.Conn, 10)
	for i := range conns {
		conns[i] = dialHoldConn(t, addr, nil)
	}

	waitDone(t, "Close with active connections", func() {
		var closers sync.WaitGroup
		for range 2 {
			closers.Go(f.Close)
		}
		closers.Wait()
	})
	if n := f.activeConnCount(); n != 0 {
		t.Fatalf("%d active connections left after Close", n)
	}
	if n := f.peerMapLen(); n != 0 {
		t.Fatalf("%d peer entries left after Close", n)
	}
	if err := f.Start([]InboundTCP{{ListenPort: 1, Target: "127.0.0.1:1"}}, nodeIP4); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("expected ErrClosed from Start after Close, got %v", err)
	}
}

func TestTCPInboundForwarderHalfCloseFailureDoesNotHang(t *testing.T) {
	ln := newSyntheticPeerListener()
	localPipe, backend := net.Pipe()
	defer backend.Close()

	f := NewTCPInboundForwarder(fixedTCPListener{ln}, t.Logf)
	f.dialTarget = func(context.Context, string, string) (net.Conn, error) {
		return halfCloseFailure{localPipe}, nil
	}
	t.Cleanup(f.Close)
	if err := f.Start([]InboundTCP{{ListenPort: 19132, Target: "127.0.0.1:19132"}}, nodeIP4); err != nil {
		t.Fatal(err)
	}

	client, server := net.Pipe()
	ln.accept <- &peerAddrConn{Conn: server, remote: &net.TCPAddr{IP: net.IPv4(100, 64, 0, 5), Port: 50000}}
	eventually(t, "connection admitted", func() bool { return f.activeConnCount() == 1 })

	// Closing the client triggers EOF -> CloseWrite() failure on localPipe -> must close both ends so backend unblocks.
	client.Close()
	eventually(t, "connection torn down after half-close failure", func() bool {
		return f.activeConnCount() == 0 && f.peerMapLen() == 0
	})
}

func TestTCPInboundForwarderAcceptErrorsBackOff(t *testing.T) {
	inner, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &failingListener{Listener: inner}
	f := NewTCPInboundForwarder(fixedTCPListener{ln}, nil)
	if err := f.Start([]InboundTCP{{ListenPort: 19132, Target: "127.0.0.1:19132"}}, nodeIP4); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	waitDone(t, "Close during accept backoff", f.Close)
	if n := ln.accepts.Load(); n > 10 {
		t.Fatalf("accept loop retried %d times in 200ms", n)
	}
}

func TestTCPInboundForwarderUnreachableTargetRedactsPeerAndRecovers(t *testing.T) {
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := probe.Addr().String()
	probe.Close()

	tailnet, logs := &fakeTCPTailnet{}, &logLines{}
	f := NewTCPInboundForwarder(tailnet, logs.logf)
	t.Cleanup(f.Close)
	if err := f.Start([]InboundTCP{{ListenPort: 19132, Target: target}}, nodeIP4); err != nil {
		t.Fatal(err)
	}
	addr := tailnet.listeners[0].Addr().String()

	for range 10 {
		c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
		if err == nil {
			_, _ = io.ReadAll(c)
			if logs.count(c.LocalAddr().String()) != 0 {
				t.Fatal("a peer's address was logged")
			}
			c.Close()
		}
	}
	eventually(t, "dial failure warnings", func() bool { return logs.count("connecting to") >= 1 })
	if n := logs.count("connecting to"); n > 4 { // At most 3 + "[RATELIMIT] ..."
		t.Fatalf("expected rate-limited warnings, got %d", n)
	}

	startTCPEchoTarget(t, "tcp4", target)
	if err := tcpRoundTrip("tcp4", addr, "recovered"); err != nil {
		t.Fatal(err)
	}
}

// startSynthetic starts f, whose listener is ln, and returns a function that connects as a peer.
func startSynthetic(t *testing.T, f *TCPInboundForwarder, ln *syntheticPeerListener) (connect func(net.Addr) net.Conn) {
	t.Helper()
	t.Cleanup(f.Close)
	if err := f.Start([]InboundTCP{{ListenPort: 19132, Target: "127.0.0.1:19132"}}, nodeIP4); err != nil {
		t.Fatal(err)
	}
	return func(peer net.Addr) net.Conn {
		client, server := net.Pipe()
		t.Cleanup(func() { client.Close() })
		ln.accept <- &peerAddrConn{Conn: server, remote: peer}
		return client
	}
}

var syntheticPeer = &net.TCPAddr{IP: net.IPv4(100, 64, 0, 5), Port: 50000}

func TestTCPInboundForwarderCloseInterruptsDial(t *testing.T) {
	ln, logs := newSyntheticPeerListener(), &logLines{}
	f := NewTCPInboundForwarder(fixedTCPListener{ln}, logs.logf)
	f.dialTimeout = time.Hour
	dialing := make(chan struct{})
	f.dialTarget = func(ctx context.Context, _, _ string) (net.Conn, error) {
		close(dialing)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	client := startSynthetic(t, f, ln)(syntheticPeer)
	<-dialing
	waitDone(t, "Close while dialing the target", f.Close)
	expectClosed(t, client)
	if f.activeConnCount() != 0 || f.peerMapLen() != 0 {
		t.Fatal("the connection was not released")
	}
	if logs.count("connecting to") != 0 {
		t.Fatal("shutdown was reported as a dial failure")
	}
}

func TestTCPInboundForwarderDialSucceedingAfterCloseIsNotRelayed(t *testing.T) {
	ln := newSyntheticPeerListener()
	f := NewTCPInboundForwarder(fixedTCPListener{ln}, t.Logf)
	local, target := net.Pipe()
	defer target.Close()
	dialing := make(chan struct{})
	f.dialTarget = func(ctx context.Context, _, _ string) (net.Conn, error) {
		close(dialing)
		<-ctx.Done() // Close cancels ctx only after marking f as closed.
		return local, nil
	}
	client := startSynthetic(t, f, ln)(syntheticPeer)
	<-dialing
	waitDone(t, "Close while the target accepts", f.Close)
	expectClosed(t, client)
	expectClosed(t, target)
}

func TestTCPInboundForwarderDialTimeoutReleasesConnection(t *testing.T) {
	ln, logs := newSyntheticPeerListener(), &logLines{}
	f := NewTCPInboundForwarder(fixedTCPListener{ln}, logs.logf)
	f.dialTimeout = 20 * time.Millisecond
	f.maxPerPeer = 1
	f.dialTarget = func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	connect := startSynthetic(t, f, ln)
	for i := range 2 { // The second connection needs the slot of the first.
		expectClosed(t, connect(syntheticPeer))
		eventually(t, "connection released", func() bool { return f.activeConnCount() == 0 && f.peerMapLen() == 0 })
		if n := logs.count("connecting to"); n != i+1 {
			t.Fatalf("expected %d dial failures, got %d", i+1, n)
		}
	}
}

func TestTCPInboundForwarderDropsConnectionsWithoutPeerAddress(t *testing.T) {
	ln := newSyntheticPeerListener()
	f := NewTCPInboundForwarder(fixedTCPListener{ln}, t.Logf)
	f.dialTarget = func(context.Context, string, string) (net.Conn, error) {
		local, target := net.Pipe()
		go func() { _, _ = target.Write([]byte("OK")) }()
		return local, nil
	}
	connect := startSynthetic(t, f, ln)
	// Netstack reports no address if the peer reset the connection before it was accepted.
	for _, addr := range []net.Addr{nil, &net.TCPAddr{}, textAddr("pipe")} {
		expectClosed(t, connect(addr))
	}
	if n := f.activeConnCount(); n != 0 {
		t.Fatalf("%d connections without a peer address were admitted", n)
	}
	client := connect(syntheticPeer)
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(client, make([]byte, 2)); err != nil {
		t.Fatalf("a valid peer was not served afterwards: %v", err)
	}
}

func TestTCPInboundForwarderCloseInterruptsStalledWrites(t *testing.T) {
	ln := newSyntheticPeerListener()
	f := NewTCPInboundForwarder(fixedTCPListener{ln}, t.Logf)
	local, target := net.Pipe()
	defer target.Close()
	f.dialTarget = func(context.Context, string, string) (net.Conn, error) { return local, nil }
	client := startSynthetic(t, f, ln)(syntheticPeer)
	// A pipe write returns once the relay has read the data. Neither end reads, so relaying it on then blocks.
	for _, c := range []net.Conn{client, target} {
		_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte("stalled")); err != nil {
			t.Fatal(err)
		}
	}
	waitDone(t, "Close with stalled writes in both directions", f.Close)
}

func TestTCPInboundForwarderCloseDuringConnectionChurn(t *testing.T) {
	target := startTCPEchoTarget(t, "tcp4", "127.0.0.1:0")
	for range 20 {
		tailnet := &fakeTCPTailnet{}
		f := NewTCPInboundForwarder(tailnet, nil)
		f.maxPerPeer = 4
		if err := f.Start([]InboundTCP{{ListenPort: 19132, Target: target}}, nodeIP4); err != nil {
			t.Fatal(err)
		}
		addr := tailnet.listeners[0].Addr().String()
		var clients sync.WaitGroup
		for range 8 {
			clients.Go(func() {
				for range 5 {
					c, err := net.DialTimeout("tcp4", addr, time.Second)
					if err != nil {
						return
					}
					_ = c.SetDeadline(time.Now().Add(5 * time.Second))
					_, _ = c.Write([]byte("x"))
					_, _ = c.Read(make([]byte, 1))
					c.Close()
				}
			})
		}
		time.Sleep(time.Millisecond)
		waitDone(t, "Close during connection churn", f.Close)
		clients.Wait()
		if f.activeConnCount() != 0 || f.peerMapLen() != 0 {
			t.Fatal("connections left after Close")
		}
	}
}
