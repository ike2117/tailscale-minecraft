package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"tailscale.com/net/tsdial"
)

const (
	defaultDialTimeout = 15 * time.Second
	maxAcceptBackoff   = time.Second
)

var errNotTailnet = errors.New("target is not reachable through the tailnet; refusing host network connection")

// Dialer abstracts tailnetDialer so forwarding logic can be unit tested without a live tailnet.
type Dialer interface {
	Dial(ctx context.Context, network, address string) (net.Conn, error)
}

// tailnetDialer connects only through the node's userspace network stack.
//
// tsnet.Server.Dial falls back to the host network when no tailnet peer routes the target (for example an
// unknown MagicDNS name that resolves through host DNS), which could reach host services or this process's own
// listeners. So the target is resolved and classified first, and then the resolved address is handed straight to
// the netstack dialer, which has no such fallback.
//
// The bool returned by tsdial.Dialer.UserDialPlan is not enough: it can be true for addresses in the
// route table that no peer serves, which tsdial then dials with a host socket.
type tailnetDialer struct {
	dialer  *tsdial.Dialer
	nodeIPs func() (ip4, ip6 netip.Addr)
}

func (d tailnetDialer) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" {
		return nil, fmt.Errorf("unsupported network %q", network)
	}
	if d.dialer.UseNetstackForIP == nil || d.dialer.NetstackDialTCP == nil {
		return nil, errors.New("tsnet userspace dialer is not initialized")
	}
	ip4, ip6 := d.nodeIPs()
	if !ip4.IsValid() && !ip6.IsValid() {
		return nil, errors.New("this node has no Tailscale address yet")
	}

	// Only address families this node has can be used as a source. IPv4 is tried first.
	var lookupErr, dialErr error
	refused := false
	for _, family := range []struct {
		network string
		source  netip.Addr
	}{{"tcp4", ip4}, {"tcp6", ip6}} {
		if !family.source.IsValid() {
			continue
		}
		dst, _, err := d.dialer.UserDialPlan(ctx, family.network, address)
		if err != nil {
			lookupErr = cmp.Or(lookupErr, err)
			continue
		}
		if dst.Addr().Is4() != family.source.Is4() {
			continue // An IP literal of the other family, which UserDialPlan returns as is.
		}
		if !d.dialer.UseNetstackForIP(dst.Addr()) {
			refused = true
			continue
		}
		conn, err := d.dialer.NetstackDialTCP(ctx, dst)
		if err != nil {
			dialErr = cmp.Or(dialErr, err)
			continue
		}
		if d.isFromNode(conn) {
			return conn, nil
		}
		_ = conn.Close()
		refused = true
	}
	if dialErr != nil {
		return nil, dialErr
	}
	if lookupErr != nil && !refused {
		return nil, lookupErr
	}
	return nil, errNotTailnet
}

// isFromNode reports whether conn's source is one of this node's current Tailscale addresses. It is defense in
// depth: a connection that somehow used the host network would have a host source address.
func (d tailnetDialer) isFromNode(conn net.Conn) bool {
	local, err := netip.ParseAddrPort(conn.LocalAddr().String())
	if err != nil {
		return false
	}
	ip := local.Addr().Unmap()
	ip4, ip6 := d.nodeIPs()
	return ip == ip4 || ip == ip6
}

// Forwarder manages local loopback TCP listeners that dial outbound over the tailnet.
// It never opens any listener on the tailnet side; see TCPInboundForwarder and UDPForwarder for opt-in inbound forwards.
type Forwarder struct {
	dialer      Dialer
	dialTimeout time.Duration
	logf        func(format string, args ...any)

	mu        sync.Mutex
	listeners []net.Listener
	wg        sync.WaitGroup
	cancels   []context.CancelFunc
}

func NewForwarder(dialer Dialer, logf func(format string, args ...any)) *Forwarder {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Forwarder{
		dialer:      dialer,
		dialTimeout: defaultDialTimeout,
		logf:        logf,
	}
}

// Start binds every configured numeric loopback listener and begins forwarding accepted TCP
// connections to their tailnet targets until ctx is canceled or Close is called.
func (f *Forwarder) Start(ctx context.Context, forwards []TCPForward) error {
	var opened []net.Listener
	for _, fwd := range forwards {
		bindAddr, network, err := parseLoopbackBind(fwd.BindAddress)
		if err != nil {
			closeAll(opened)
			return fmt.Errorf("invalid loopback bind %q: %w", fwd.BindAddress, err)
		}
		ln, err := net.Listen(network, bindAddr)
		if err != nil {
			closeAll(opened)
			return fmt.Errorf("listen %s %s: %w", network, bindAddr, err)
		}
		opened = append(opened, ln)
		f.logf("TCP forward listening on %s -> %s", ln.Addr().String(), fwd.Target)
	}

	ctx, cancel := context.WithCancel(ctx)
	f.mu.Lock()
	f.listeners = append(f.listeners, opened...)
	f.cancels = append(f.cancels, cancel)
	f.mu.Unlock()

	for i, ln := range opened {
		target := forwards[i].Target
		f.wg.Add(1)
		go func(listener net.Listener, dest string) {
			defer f.wg.Done()
			f.acceptLoop(ctx, listener, dest)
		}(ln, target)
	}

	// Close listeners as soon as ctx is canceled so accept loops exit promptly.
	context.AfterFunc(ctx, func() { closeAll(opened) })

	return nil
}

// Addrs returns a snapshot of the bound addresses (useful for tests).
func (f *Forwarder) Addrs() []net.Addr {
	f.mu.Lock()
	defer f.mu.Unlock()
	addrs := make([]net.Addr, 0, len(f.listeners))
	for _, ln := range f.listeners {
		addrs = append(addrs, ln.Addr())
	}
	return addrs
}

// Close closes all listeners and active connections, then waits for their goroutines to finish.
func (f *Forwarder) Close() {
	f.mu.Lock()
	listeners, cancels := f.listeners, f.cancels
	f.listeners, f.cancels = nil, nil
	f.mu.Unlock()
	closeAll(listeners)
	for _, cancel := range cancels {
		cancel()
	}
	f.wg.Wait()
}

func (f *Forwarder) acceptLoop(ctx context.Context, ln net.Listener, target string) {
	var backoff time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// Back off so a persistent error such as fd exhaustion cannot spin or flood the log.
			backoff = min(max(2*backoff, 5*time.Millisecond), maxAcceptBackoff)
			f.logf("accept error on %s: %v; retrying in %v", ln.Addr().String(), err, backoff)
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return
			}
			continue
		}
		backoff = 0
		f.wg.Add(1)
		go func(local net.Conn) {
			defer f.wg.Done()
			f.handleConn(ctx, local, target)
		}(conn)
	}
}

func (f *Forwarder) handleConn(ctx context.Context, local net.Conn, target string) {
	defer local.Close()

	dialCtx, cancel := context.WithTimeout(ctx, f.dialTimeout)
	remote, err := f.dialer.Dial(dialCtx, "tcp", target)
	cancel()
	if err != nil {
		f.logf("dial tailnet target %s failed: %v", target, err)
		return
	}
	defer remote.Close()

	relayBidirectional(ctx, local, remote)
}

// relayBidirectional copies bytes between a and b until both directions end or ctx is canceled.
// A clean EOF is propagated as a half-close so the other direction can finish. After an error, or if
// half-closing fails or is unsupported, both sides are closed so the other direction cannot block forever.
func relayBidirectional(ctx context.Context, a, b net.Conn) {
	closeBoth := func() {
		_ = a.Close()
		_ = b.Close()
	}
	// Unblock io.Copy if ctx is canceled while connections are idle.
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()

	pump := func(dst, src net.Conn) {
		if _, err := io.Copy(dst, src); err != nil || !closeWrite(dst) {
			closeBoth()
		}
	}
	var copyWG sync.WaitGroup
	copyWG.Add(1)
	go func() {
		defer copyWG.Done()
		pump(b, a)
	}()
	pump(a, b)
	copyWG.Wait()
}

// closeWrite half-closes c and reports whether that succeeded. It fails if c does not support it.
func closeWrite(c net.Conn) bool {
	hc, ok := c.(interface{ CloseWrite() error })
	return ok && hc.CloseWrite() == nil
}

func closeAll(listeners []net.Listener) {
	for _, ln := range listeners {
		_ = ln.Close()
	}
}
