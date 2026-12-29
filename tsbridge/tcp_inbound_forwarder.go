package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/types/logger"
)

const (
	// maxInboundTCPConns bounds active relayed connections across all inbound TCP listeners together.
	maxInboundTCPConns = 512
	// maxInboundTCPConnsPerPeer bounds one source IP's share across all listeners, so one peer cannot
	// exhaust the forwarder's connection budget. A dual-stack peer can use this many per address family.
	maxInboundTCPConnsPerPeer = 32
	// inboundTCPDialTimeout bounds how long dialing a local loopback target may wait.
	inboundTCPDialTimeout = 5 * time.Second
	// With netstack's 9 unanswered probes, an idle connection with no unacknowledged sent data whose peer vanished
	// (such as a phone that lost its network) normally expires after about 6.5 minutes. Netstack's own defaults would
	// hold its place in the limits for over 2 hours. With unacknowledged data, TCP retransmission timeouts govern instead.
	inboundTCPKeepaliveIdle     = 2 * time.Minute
	inboundTCPKeepaliveInterval = 30 * time.Second
)

// setInboundTCPKeepalive shortens the TCP keepalive of connections that netstack accepts from the tailnet. gonet's
// connections do not expose keepalive options, so this uses the knobs netstack reads for each new connection. Call it
// before starting tsnet.
func setInboundTCPKeepalive() {
	envknob.Setenv("TS_NETSTACK_KEEPALIVE_IDLE", inboundTCPKeepaliveIdle.String())
	envknob.Setenv("TS_NETSTACK_KEEPALIVE_INTERVAL", inboundTCPKeepaliveInterval.String())
}

// checkPeerAPIConflict rejects entries whose port the node's own PeerAPI uses on one of nodeIPs. Netstack hands
// connections to that port to PeerAPI before it looks for tsnet listeners, and tsnet's Listen does not report the
// conflict, so such a forward would never receive a connection.
func checkPeerAPIConflict(entries []InboundTCP, peerAPIURLs []string, nodeIPs []netip.Addr) error {
	if len(entries) == 0 {
		return nil
	}
	for _, raw := range peerAPIURLs {
		u, err := url.Parse(raw)
		if err != nil {
			return fmt.Errorf("parse this node's PeerAPI URL: %w", err)
		}
		peerAPI, err := netip.ParseAddrPort(u.Host)
		if err != nil {
			return fmt.Errorf("parse this node's PeerAPI URL %q: %w", raw, err)
		}
		if !slices.Contains(nodeIPs, peerAPI.Addr()) {
			continue
		}
		for _, entry := range entries {
			if entry.ListenPort == int(peerAPI.Port()) {
				return fmt.Errorf("[InboundTCP] ListenPort %d is already used by Tailscale's PeerAPI on this node (%s); "+
					"choose a different ListenPort", entry.ListenPort, peerAPI)
			}
		}
	}
	return nil
}

// TCPListener opens TCP listeners on the tailnet. *tsnet.Server implements it: its Listen binds only
// inside the node's userspace network stack, never on a host interface.
type TCPListener interface {
	Listen(network, addr string) (net.Listener, error)
}

// TCPInboundForwarder relays TCP connections from tailnet peers to validated numeric loopback targets.
type TCPInboundForwarder struct {
	tailnet     TCPListener
	dialTimeout time.Duration
	dialTarget  func(ctx context.Context, network, addr string) (net.Conn, error)
	maxConns    int
	maxPerPeer  int
	logf        logger.Logf
	warnf       logger.Logf // rate limited, since peers can trigger these messages at will

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu        sync.Mutex
	closed    bool
	listeners []*inboundTCPListener
	conns     map[*inboundTCPConn]struct{}
	peerConns map[netip.Addr]int // number of active connections by source IP, without zero entries
}

// inboundTCPListener is one opened listener: one InboundTCP entry on one of the node's addresses.
type inboundTCPListener struct {
	ln     net.Listener
	port   int
	target netip.AddrPort
}

type inboundTCPConn struct {
	peerIP netip.Addr
	remote net.Conn
	local  net.Conn // set once dialed; guarded by TCPInboundForwarder.mu
}

func NewTCPInboundForwarder(tailnet TCPListener, logf logger.Logf) *TCPInboundForwarder {
	if logf == nil {
		logf = logger.Discard
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &TCPInboundForwarder{
		tailnet:     tailnet,
		dialTimeout: inboundTCPDialTimeout,
		maxConns:    maxInboundTCPConns,
		maxPerPeer:  maxInboundTCPConnsPerPeer,
		logf:        logf,
		warnf:       logger.RateLimitedFn(logf, time.Minute, 3, 100),
		ctx:         ctx,
		cancel:      cancel,
		conns:       make(map[*inboundTCPConn]struct{}),
		peerConns:   make(map[netip.Addr]int),
	}
}

// Start opens every entry's port on each valid address in nodeIPs and relays until Close is called.
// IPv4 and IPv6 addresses are bound explicitly using tcp4 and tcp6 inside the node's userspace netstack.
// If any listener fails, all already-opened listeners are closed again. Without entries, nothing is opened.
func (f *TCPInboundForwarder) Start(entries []InboundTCP, nodeIPs ...netip.Addr) (err error) {
	if len(entries) == 0 {
		return nil
	}
	var opened []*inboundTCPListener
	defer func() {
		if err != nil {
			closeInboundTCPListeners(opened)
		}
	}()
	for _, entry := range entries {
		target, err := parseLoopbackAddrPort(entry.Target)
		if err != nil {
			return fmt.Errorf("invalid target for inbound TCP port %d: %w", entry.ListenPort, err)
		}
		if entry.ListenPort < 1 || entry.ListenPort > 65535 {
			return fmt.Errorf("invalid inbound TCP port %d", entry.ListenPort)
		}
		for _, ip := range nodeIPs {
			if !ip.IsValid() {
				continue
			}
			network := "tcp4"
			if ip.Is6() {
				network = "tcp6"
			}
			addr := netip.AddrPortFrom(ip, uint16(entry.ListenPort)).String()
			ln, err := f.tailnet.Listen(network, addr)
			if err != nil {
				return fmt.Errorf("listen on tailnet %s %s: %w", network, addr, err)
			}
			opened = append(opened, &inboundTCPListener{
				ln: ln, port: entry.ListenPort, target: target,
			})
			f.logf("Inbound TCP listening on tailnet %s -> %s", addr, target)
		}
	}
	if len(opened) == 0 {
		return errors.New("this node has no Tailscale address to listen on")
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return net.ErrClosed
	}
	f.listeners = append(f.listeners, opened...)
	for _, l := range opened {
		f.wg.Add(1)
		go f.acceptLoop(l)
	}
	return nil
}

// Close closes all listeners and active connections, then waits for their goroutines to finish.
func (f *TCPInboundForwarder) Close() {
	f.mu.Lock()
	var listeners []*inboundTCPListener
	var toClose []net.Conn
	if !f.closed {
		f.closed = true
		f.cancel()
		listeners = f.listeners
		for tc := range f.conns {
			toClose = append(toClose, tc.remote)
			if tc.local != nil {
				toClose = append(toClose, tc.local)
			}
		}
	}
	f.mu.Unlock()

	closeInboundTCPListeners(listeners)
	for _, c := range toClose {
		_ = c.Close()
	}
	f.wg.Wait()
}

func (f *TCPInboundForwarder) isClosed() bool {
	return f.ctx.Err() != nil
}

func (f *TCPInboundForwarder) acceptLoop(l *inboundTCPListener) {
	defer f.wg.Done()
	var backoff time.Duration
	for {
		conn, err := l.ln.Accept()
		if f.isClosed() {
			if conn != nil {
				_ = conn.Close()
			}
			return
		}
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			backoff = min(max(2*backoff, 5*time.Millisecond), maxAcceptBackoff)
			f.warnf("inbound TCP port %d: accepting from the tailnet failed: %v", l.port, withoutAddrs(err))
			select {
			case <-time.After(backoff):
			case <-f.ctx.Done():
				return
			}
			continue
		}
		backoff = 0

		ip, ok := remoteIP(conn)
		if !ok {
			_ = conn.Close()
			f.warnf("inbound TCP port %d: dropping connection without a valid peer address", l.port)
			continue
		}
		tc := f.admit(l.port, ip, conn)
		if tc == nil {
			_ = conn.Close()
			continue
		}
		go f.handleConn(l, tc)
	}
}

// admit registers conn against the per-IP and global connection caps and adds to f.wg under f.mu so
// Close never misses an admitted connection. Returns nil if the connection must be rejected.
func (f *TCPInboundForwarder) admit(port int, ip netip.Addr, conn net.Conn) *inboundTCPConn {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	if f.peerConns[ip] >= f.maxPerPeer {
		f.warnf("inbound TCP port %d: a peer reached the per-IP connection limit (%d); rejecting new connections",
			port, f.maxPerPeer)
		return nil
	}
	if len(f.conns) >= f.maxConns {
		f.warnf("inbound TCP port %d: connection limit (%d) reached; rejecting new connections", port, f.maxConns)
		return nil
	}
	tc := &inboundTCPConn{peerIP: ip, remote: conn}
	f.conns[tc] = struct{}{}
	f.peerConns[ip]++
	f.wg.Add(1)
	return tc
}

func (f *TCPInboundForwarder) handleConn(l *inboundTCPListener, tc *inboundTCPConn) {
	defer f.wg.Done()
	defer f.release(tc)

	network := "tcp4"
	if l.target.Addr().Is6() {
		network = "tcp6"
	}
	dialCtx, cancel := context.WithTimeout(f.ctx, f.dialTimeout)
	local, err := f.dial(dialCtx, network, l.target.String())
	cancel()
	if err != nil {
		if !f.isClosed() {
			f.warnf("inbound TCP port %d: connecting to %v failed: %v", l.port, l.target, withoutAddrs(err))
		}
		return
	}

	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		_ = local.Close()
		return
	}
	tc.local = local
	f.mu.Unlock()

	relayBidirectional(f.ctx, tc.remote, local)
}

func (f *TCPInboundForwarder) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if f.dialTarget != nil {
		return f.dialTarget(ctx, network, addr)
	}
	d := net.Dialer{Timeout: f.dialTimeout}
	return d.DialContext(ctx, network, addr)
}

// release removes tc from the active connection counters at most once and closes both ends.
func (f *TCPInboundForwarder) release(tc *inboundTCPConn) {
	f.mu.Lock()
	local := tc.local
	if _, ok := f.conns[tc]; ok {
		delete(f.conns, tc)
		if f.peerConns[tc.peerIP]--; f.peerConns[tc.peerIP] == 0 {
			delete(f.peerConns, tc.peerIP)
		}
	}
	f.mu.Unlock()
	_ = tc.remote.Close()
	if local != nil {
		_ = local.Close()
	}
}

func remoteIP(conn net.Conn) (netip.Addr, bool) {
	addr := conn.RemoteAddr()
	if addr == nil {
		return netip.Addr{}, false
	}
	if tcpAddr, ok := addr.(*net.TCPAddr); ok {
		ap := tcpAddr.AddrPort()
		if ap.IsValid() {
			return ap.Addr().Unmap(), true
		}
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

func closeInboundTCPListeners(listeners []*inboundTCPListener) {
	for _, l := range listeners {
		_ = l.ln.Close()
	}
}
