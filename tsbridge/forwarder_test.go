package main

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type fakeDialer struct {
	backendAddr string
	lastTarget  atomic.Value
}

func (d *fakeDialer) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	d.lastTarget.Store(address)
	var nd net.Dialer
	return nd.DialContext(ctx, network, d.backendAddr)
}

func TestForwarderBidirectionalTCPAndCleanShutdown(t *testing.T) {
	// Spin up an echo TCP server standing in for a tailnet service.
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	defer backend.Close()

	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Pick a free loopback port cleanly.
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate free loopback port: %v", err)
	}
	bindAddr := probe.Addr().String()
	_ = probe.Close()

	dialer := &fakeDialer{backendAddr: backend.Addr().String()}
	fwd := NewForwarder(dialer, t.Logf)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	err = fwd.Start(ctx, []TCPForward{
		{BindAddress: bindAddr, Target: "100.64.0.10:25565"},
	})
	if err != nil {
		t.Fatalf("start forwarder: %v", err)
	}

	conn, err := net.DialTimeout("tcp4", bindAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial forwarder: %v", err)
	}

	payload := "hello-tailnet-minecraft"
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		_ = tcpConn.CloseWrite()
	}

	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("expected %q, got %q", payload, string(got))
	}
	if target, _ := dialer.lastTarget.Load().(string); target != "100.64.0.10:25565" {
		t.Fatalf("expected dialer target 100.64.0.10:25565, got %q", target)
	}

	cancel()
	fwd.Close()

	if _, err := net.DialTimeout("tcp4", bindAddr, 300*time.Millisecond); err == nil {
		t.Fatalf("expected listener on %s to be closed after shutdown", bindAddr)
	}
}

// startIdleForward opens one connection through fwd and returns both of its outer ends.
func startIdleForward(t *testing.T, fwd *Forwarder, backend net.Listener) (client, server net.Conn) {
	t.Helper()
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bindAddr := probe.Addr().String()
	probe.Close()
	if err := fwd.Start(context.Background(), []TCPForward{{BindAddress: bindAddr, Target: "peer:1"}}); err != nil {
		t.Fatal(err)
	}
	if client, err = net.DialTimeout("tcp4", bindAddr, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	if server, err = backend.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return client, server
}

func waitDone(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out: %s", what)
	}
}

func TestCloseTerminatesIdleConnections(t *testing.T) {
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	fwd := NewForwarder(&fakeDialer{backendAddr: backend.Addr().String()}, nil)
	startIdleForward(t, fwd, backend)
	waitDone(t, "Close with an idle connection and a live parent context", fwd.Close)
}

func TestRemoteResetReleasesBothDirections(t *testing.T) {
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	fwd := NewForwarder(&fakeDialer{backendAddr: backend.Addr().String()}, nil)
	_, server := startIdleForward(t, fwd, backend)

	fwd.mu.Lock()
	closeAll(fwd.listeners) // Only the connection keeps the wait group busy.
	fwd.mu.Unlock()
	_ = server.(*net.TCPConn).SetLinger(0)
	server.Close()
	// The client neither closes nor writes, so only the reset can end the connection.
	waitDone(t, "connection teardown after remote reset", fwd.wg.Wait)
}

type failingListener struct {
	net.Listener
	accepts atomic.Int32
}

func (l *failingListener) Accept() (net.Conn, error) {
	l.accepts.Add(1)
	return nil, errors.New("too many open files")
}

func TestAcceptErrorsBackOff(t *testing.T) {
	inner, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer inner.Close()
	ln := &failingListener{Listener: inner}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	NewForwarder(&fakeDialer{}, nil).acceptLoop(ctx, ln, "peer:1")
	if n := ln.accepts.Load(); n > 10 {
		t.Fatalf("accept loop retried %d times in 200ms", n)
	}
}

func TestCancelOnEOF(t *testing.T) {
	r, w := io.Pipe()
	canceled := make(chan struct{})
	go cancelOnEOF(r, func() { close(canceled) })
	select {
	case <-canceled:
		t.Fatal("canceled while stdin was still open")
	case <-time.After(50 * time.Millisecond):
	}
	w.Close()
	waitDone(t, "cancel after EOF", func() { <-canceled })
}

// halfCloseFailure is a connection whose CloseWrite fails, as after a concurrent reset.
type halfCloseFailure struct{ net.Conn }

func (halfCloseFailure) CloseWrite() error { return errors.New("transport endpoint is not connected") }

type pipeDialer struct{ remote net.Conn }

func (d pipeDialer) Dial(context.Context, string, string) (net.Conn, error) { return d.remote, nil }

func TestFailedHalfCloseReleasesBothDirections(t *testing.T) {
	local, client := net.Pipe()
	remote, server := net.Pipe()
	defer server.Close()
	fwd := NewForwarder(pipeDialer{halfCloseFailure{remote}}, nil)
	done := make(chan struct{})
	go func() { defer close(done); fwd.handleConn(context.Background(), local, "peer:1") }()

	// The server neither closes nor writes, so only the failed half-close can end its direction.
	client.Close()
	waitDone(t, "connection teardown after a failed half-close", func() { <-done })
}
