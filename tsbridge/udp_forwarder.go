package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"tailscale.com/types/logger"
)

const (
	// maxUDPSessions bounds sockets and goroutines across all inbound UDP listeners together.
	maxUDPSessions = 512
	// maxUDPSessionsPerPeer bounds one source IP's share of them, also across all listeners, so a peer that cycles
	// through source ports cannot lock out the others. A dual-stack peer can use this many for each address family.
	maxUDPSessionsPerPeer = 32
	udpIdleTimeout        = 2 * time.Minute
	// udpReplyQueueLen bounds the replies waiting for a listener's writer.
	udpReplyQueueLen = 256
	// udpWriteTimeout bounds how long one reply may hold up a listener's other replies.
	udpWriteTimeout = 500 * time.Millisecond
	// udpBufferSize holds any UDP datagram, so none is truncated.
	udpBufferSize = 65535
)

// PacketListener opens UDP listeners on the tailnet. *tsnet.Server implements it: its ListenPacket binds only
// inside the node's userspace network stack, never on a host interface.
type PacketListener interface {
	ListenPacket(network, addr string) (net.PacketConn, error)
}

// UDPForwarder relays datagrams from tailnet peers to numeric loopback targets, and the targets' replies back.
// Each peer endpoint gets its own loopback socket, so the target can tell peers apart by source port.
type UDPForwarder struct {
	tailnet            PacketListener
	idleTimeout        time.Duration
	writeTimeout       time.Duration
	maxSessions        int
	maxSessionsPerPeer int
	logf               logger.Logf
	warnf              logger.Logf // rate limited, since peers can trigger these messages at will
	done               chan struct{}
	wg                 sync.WaitGroup

	mu           sync.Mutex
	closed       bool
	listeners    []*udpListener
	sessions     map[udpSessionKey]*udpSession
	peerSessions map[netip.Addr]int // number of sessions by source IP, without zero entries
}

// udpListener is one opened listener: one InboundUDP entry on one of the node's addresses.
type udpListener struct {
	conn    net.PacketConn
	port    int
	target  netip.AddrPort
	replies chan udpReply // sent by writeReplies; never closed
}

type udpReply struct {
	payload []byte
	peer    *net.UDPAddr
}

type udpSessionKey struct {
	listener *udpListener
	peer     netip.AddrPort
}

type udpSession struct {
	key   udpSessionKey
	local *net.UDPConn // connected, so the kernel discards datagrams that are not from the target
	// lastSeen is when the peer last sent a datagram, guarded by UDPForwarder.mu. Replies do not count, or a target
	// that keeps sending would hold the session of a disconnected peer open.
	lastSeen time.Time
}

func NewUDPForwarder(tailnet PacketListener, logf logger.Logf) *UDPForwarder {
	if logf == nil {
		logf = logger.Discard
	}
	return &UDPForwarder{
		tailnet:            tailnet,
		idleTimeout:        udpIdleTimeout,
		writeTimeout:       udpWriteTimeout,
		maxSessions:        maxUDPSessions,
		maxSessionsPerPeer: maxUDPSessionsPerPeer,
		logf:               logf,
		warnf:              logger.RateLimitedFn(logf, time.Minute, 3, 100),
		done:               make(chan struct{}),
		sessions:           make(map[udpSessionKey]*udpSession),
		peerSessions:       make(map[netip.Addr]int),
	}
}

// Start opens every entry's port on each valid address in nodeIPs and relays until Close is called. ListenPacket
// accepts neither an empty nor an unspecified host, so IPv4 and IPv6 need separate listeners. If any listener
// fails, all of them are closed again. Without entries, nothing is opened.
func (f *UDPForwarder) Start(entries []InboundUDP, nodeIPs ...netip.Addr) (err error) {
	if len(entries) == 0 {
		return nil
	}
	var opened []*udpListener
	defer func() {
		if err != nil {
			closeUDPListeners(opened)
		}
	}()
	for _, entry := range entries {
		target, err := parseLoopbackAddrPort(entry.Target)
		if err != nil {
			return fmt.Errorf("invalid target for inbound UDP port %d: %w", entry.ListenPort, err)
		}
		if entry.ListenPort < 1 || entry.ListenPort > 65535 {
			return fmt.Errorf("invalid inbound UDP port %d", entry.ListenPort)
		}
		for _, ip := range nodeIPs {
			if !ip.IsValid() {
				continue
			}
			network := "udp4"
			if ip.Is6() {
				network = "udp6"
			}
			addr := netip.AddrPortFrom(ip, uint16(entry.ListenPort)).String()
			conn, err := f.tailnet.ListenPacket(network, addr)
			if err != nil {
				return fmt.Errorf("listen on tailnet %s %s: %w", network, addr, err)
			}
			opened = append(opened, &udpListener{
				conn: conn, port: entry.ListenPort, target: target, replies: make(chan udpReply, udpReplyQueueLen),
			})
			f.logf("Inbound UDP listening on tailnet %s -> %s", addr, target)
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
		f.wg.Add(2)
		go f.serve(l)
		go f.writeReplies(l)
	}
	return nil
}

// Close closes all listeners and sessions, then waits for their goroutines to finish. Replies still queued are
// dropped, and a stalled write is interrupted.
func (f *UDPForwarder) Close() {
	f.mu.Lock()
	if !f.closed {
		f.closed = true
		close(f.done)
		for _, l := range f.listeners {
			// Closing a netstack endpoint does not wake its blocked writers, but an expired deadline does.
			// writeReplies checks done after setting a deadline, so it cannot undo this one unnoticed.
			_ = l.conn.SetWriteDeadline(time.Unix(1, 0))
		}
		closeUDPListeners(f.listeners)
		for _, s := range f.sessions {
			_ = s.local.Close()
		}
	}
	f.mu.Unlock()
	f.wg.Wait()
}

func (f *UDPForwarder) isClosed() bool {
	select {
	case <-f.done:
		return true
	default:
		return false
	}
}

// serve relays datagrams arriving at l to its target.
func (f *UDPForwarder) serve(l *udpListener) {
	defer f.wg.Done()
	buf := make([]byte, udpBufferSize)
	var backoff time.Duration
	for {
		n, from, err := l.conn.ReadFrom(buf)
		// Netstack reports a closed listener as io.EOF, so the error alone does not tell why reading failed.
		if f.isClosed() {
			return
		}
		if err != nil {
			backoff = min(max(2*backoff, 5*time.Millisecond), maxAcceptBackoff)
			f.warnf("inbound UDP port %d: receiving from the tailnet failed: %v", l.port, withoutAddrs(err))
			select {
			case <-time.After(backoff):
			case <-f.done:
				return
			}
			continue
		}
		backoff = 0
		udpAddr, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		peer := udpAddr.AddrPort()
		s := f.session(udpSessionKey{l, netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())})
		if s == nil {
			continue
		}
		// An error such as "connection refused" may stem from an earlier datagram. relayReplies ends broken sessions.
		if _, err := s.local.Write(buf[:n]); err != nil && !f.isClosed() {
			f.warnf("inbound UDP port %d: sending to %v failed: %v", l.port, l.target, withoutAddrs(err))
		}
	}
}

// session returns the session for key, creating it if needed, or nil if the datagram must be dropped.
func (f *UDPForwarder) session(key udpSessionKey) *udpSession {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	now := time.Now()
	if s, ok := f.sessions[key]; ok {
		s.lastSeen = now
		return s
	}
	port, target := key.listener.port, key.listener.target
	if f.peerSessions[key.peer.Addr()] >= f.maxSessionsPerPeer {
		f.warnf("inbound UDP port %d: a peer reached the per-IP session limit (%d); dropping datagrams from its new source ports",
			port, f.maxSessionsPerPeer)
		return nil
	}
	if len(f.sessions) >= f.maxSessions {
		f.warnf("inbound UDP port %d: session limit (%d) reached; dropping datagrams from new peers", port, f.maxSessions)
		return nil
	}
	local, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(target)) // Does not block.
	if err != nil {
		f.warnf("inbound UDP port %d: opening a socket to %v failed: %v", port, target, withoutAddrs(err))
		return nil
	}
	s := &udpSession{key: key, local: local, lastSeen: now}
	f.sessions[key] = s
	f.peerSessions[key.peer.Addr()]++
	f.wg.Add(1)
	go f.relayReplies(s)
	return s
}

// relayReplies queues the target's datagrams for the session's peer, until the session is idle or fails.
func (f *UDPForwarder) relayReplies(s *udpSession) {
	defer f.wg.Done()
	defer f.remove(s)
	port, target := s.key.listener.port, s.key.listener.target
	peer := net.UDPAddrFromAddrPort(s.key.peer)
	buf := make([]byte, udpBufferSize)
	if !f.keepAlive(s) {
		return
	}
	for {
		n, err := s.local.Read(buf)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				if f.keepAlive(s) {
					continue
				}
				return
			}
			// Most often "connection refused" because nothing listens on the target port. The peer's next datagram
			// opens a new session.
			if !f.isClosed() {
				f.warnf("inbound UDP port %d: receiving from %v failed: %v", port, target, withoutAddrs(err))
			}
			return
		}
		// Never block here: a session must notice that it is idle even while the tailnet accepts no replies.
		select {
		case s.key.listener.replies <- udpReply{bytes.Clone(buf[:n]), peer}:
		default:
			f.warnf("inbound UDP port %d: too many replies waiting to be sent; dropping new ones", port)
		}
	}
}

// writeReplies sends l's queued replies until Close is called. It is the only writer of l.conn, so the write deadline
// always belongs to the current reply.
func (f *UDPForwarder) writeReplies(l *udpListener) {
	defer f.wg.Done()
	for {
		var reply udpReply
		select {
		case reply = <-l.replies:
		case <-f.done:
			return
		}
		err := l.conn.SetWriteDeadline(time.Now().Add(f.writeTimeout))
		if f.isClosed() { // Check after setting the deadline; see Close.
			return
		}
		if err == nil { // Without a deadline, the write could block forever.
			_, err = l.conn.WriteTo(reply.payload, reply.peer)
		}
		if err == nil || f.isClosed() {
			continue
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			// Whatever queued up meanwhile is stale too, and would each take another timeout.
			f.warnf("inbound UDP port %d: replying timed out; dropped %d replies", l.port, 1+discardReplies(l))
			continue
		}
		f.warnf("inbound UDP port %d: replying to a peer failed: %v", l.port, withoutAddrs(err))
	}
}

// discardReplies empties l's queue and returns how many replies it held.
func discardReplies(l *udpListener) (n int) {
	for range len(l.replies) { // Bounded, since sessions may keep adding replies.
		<-l.replies // Does not block: only writeReplies, the caller, receives from the queue.
		n++
	}
	return n
}

// keepAlive moves s's read deadline to when it becomes idle, or ends the session and returns false if it already is.
// Both happen under the lock, so session never returns a session that has expired.
func (f *UDPForwarder) keepAlive(s *udpSession) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	deadline := s.lastSeen.Add(f.idleTimeout)
	if f.closed || !time.Now().Before(deadline) || s.local.SetReadDeadline(deadline) != nil {
		f.forget(s)
		return false
	}
	return true
}

func (f *UDPForwarder) remove(s *udpSession) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forget(s)
	_ = s.local.Close()
}

// forget releases s's place in the session limits, at most once. The caller must hold f.mu.
func (f *UDPForwarder) forget(s *udpSession) {
	// If s was already forgotten, the same peer may have a new session by now.
	if f.sessions[s.key] != s {
		return
	}
	delete(f.sessions, s.key)
	ip := s.key.peer.Addr()
	if f.peerSessions[ip]--; f.peerSessions[ip] == 0 {
		delete(f.peerSessions, ip)
	}
}

// withoutAddrs strips the addresses net.OpError adds, so peers' addresses are not logged.
func withoutAddrs(err error) error {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return opErr.Err
	}
	return err
}

func closeUDPListeners(listeners []*udpListener) {
	for _, l := range listeners {
		_ = l.conn.Close()
	}
}
