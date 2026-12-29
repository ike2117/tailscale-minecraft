package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/net/tsdial"
)

var (
	nodeIP4 = netip.MustParseAddr("100.64.0.1")
	nodeIP6 = netip.MustParseAddr("fd7a:115c:a1e0::1")
	peerIP4 = netip.MustParseAddr("100.64.0.2")
	peerIP6 = netip.MustParseAddr("fd7a:115c:a1e0::2")
)

// addrConn is a connection with a chosen local address.
type addrConn struct {
	net.Conn
	local  net.Addr
	closed atomic.Bool
}

func (c *addrConn) LocalAddr() net.Addr { return c.local }
func (c *addrConn) Close() error        { c.closed.Store(true); return nil }

type textAddr string

func (textAddr) Network() string  { return "tcp" }
func (a textAddr) String() string { return string(a) }

// tailnet is a tsdial.Dialer, as tsnet configures it, for a node whose peers are peerIP4 and peerIP6.
type tailnet struct {
	ip4, ip6 netip.Addr
	hosts    map[string][]netip.Addr // answers of host DNS
	dialed   []netip.AddrPort        // netstack dials
	netstack func(dst netip.AddrPort) (net.Conn, error)
	dialer   tsdial.Dialer
}

func newTailnet(ip4, ip6 netip.Addr) *tailnet {
	n := &tailnet{ip4: ip4, ip6: ip6, hosts: map[string][]netip.Addr{}}
	n.netstack = func(dst netip.AddrPort) (net.Conn, error) {
		src := n.ip4
		if dst.Addr().Is6() {
			src = n.ip6
		}
		return &addrConn{local: textAddr(netip.AddrPortFrom(src, 40000).String())}, nil
	}
	n.dialer.UseNetstackForIP = func(ip netip.Addr) bool { return ip == peerIP4 || ip == peerIP6 }
	n.dialer.NetstackDialTCP = func(_ context.Context, dst netip.AddrPort) (net.Conn, error) {
		n.dialed = append(n.dialed, dst)
		return n.netstack(dst)
	}
	n.dialer.SetUserDialResolver(func(_ context.Context, network, host string, port uint16) ([]netip.AddrPort, error) {
		var out []netip.AddrPort
		for _, ip := range n.hosts[host] {
			if strings.HasSuffix(network, "4") == ip.Is4() {
				out = append(out, netip.AddrPortFrom(ip, port))
			}
		}
		if len(out) == 0 {
			return nil, errors.New("no such host")
		}
		return out, nil
	})
	return n
}

func (n *tailnet) dial(target string) (net.Conn, error) {
	d := tailnetDialer{dialer: &n.dialer, nodeIPs: func() (netip.Addr, netip.Addr) { return n.ip4, n.ip6 }}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return d.Dial(ctx, "tcp", target)
}

func TestTailnetDialerNeverConnectsToHostNetwork(t *testing.T) {
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	host := backend.Addr().(*net.TCPAddr).AddrPort()

	for name, routes := range map[string][]netip.Prefix{
		"no routes": nil,
		// UserDialPlan reports viaTailscale=true here, yet UserDial would use a host socket.
		"route without a peer": {netip.PrefixFrom(host.Addr(), 32)},
	} {
		t.Run(name, func(t *testing.T) {
			n := newTailnet(nodeIP4, nodeIP6)
			n.dialer.SetRoutes(routes, nil)
			n.hosts["unknown.example.com"] = []netip.Addr{host.Addr()}
			for _, target := range []string{
				host.String(),
				netip.AddrPortFrom(netip.MustParseAddr("0.0.0.0"), host.Port()).String(),
				net.JoinHostPort("unknown.example.com", netPort(host)),
			} {
				if conn, err := n.dial(target); err == nil {
					conn.Close()
					t.Fatalf("expected %s to be refused", target)
				} else if !errors.Is(err, errNotTailnet) {
					t.Fatalf("unexpected error for %s: %v", target, err)
				}
			}
			if len(n.dialed) != 0 {
				t.Fatalf("netstack dialed %v", n.dialed)
			}
		})
	}

	// Anything the dialer had connected would already be in the listener's backlog.
	_ = backend.(*net.TCPListener).SetDeadline(time.Now().Add(200 * time.Millisecond))
	if conn, err := backend.Accept(); err == nil {
		conn.Close()
		t.Fatal("a refused target still received a TCP connection")
	}
}

func netPort(ap netip.AddrPort) string {
	_, port, _ := net.SplitHostPort(ap.String())
	return port
}

func TestTailnetDialerAddressFamilies(t *testing.T) {
	none := netip.Addr{}
	dual := []netip.Addr{peerIP4, peerIP6}
	for _, tc := range []struct {
		name     string
		ip4, ip6 netip.Addr
		hosts    []netip.Addr
		target   string
		want     netip.Addr // invalid if the dial must fail without reaching netstack
	}{
		{"dual-stack prefers IPv4", nodeIP4, nodeIP6, dual, "peer:80", peerIP4},
		{"IPv6-only node", none, nodeIP6, dual, "peer:80", peerIP6},
		{"IPv6-only node, IPv6 literal", none, nodeIP6, nil, "[fd7a:115c:a1e0::2]:80", peerIP6},
		{"IPv6-only node, IPv4 literal", none, nodeIP6, nil, "100.64.0.2:80", none},
		{"IPv4-only node, IPv6 literal", nodeIP4, none, nil, "[fd7a:115c:a1e0::2]:80", none},
		{"IPv6-only peer", nodeIP4, nodeIP6, []netip.Addr{peerIP6}, "peer:80", peerIP6},
		{"IPv4 address off the tailnet", nodeIP4, nodeIP6, []netip.Addr{netip.MustParseAddr("192.0.2.1"), peerIP6}, "peer:80", peerIP6},
		{"node has no address yet", none, none, dual, "peer:80", none},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newTailnet(tc.ip4, tc.ip6)
			n.hosts["peer"] = tc.hosts
			_, err := n.dial(tc.target)
			if !tc.want.IsValid() {
				if err == nil || len(n.dialed) != 0 {
					t.Fatalf("expected refusal without dialing, got err=%v dialed=%v", err, n.dialed)
				}
				return
			}
			if err != nil || len(n.dialed) != 1 || n.dialed[0] != netip.AddrPortFrom(tc.want, 80) {
				t.Fatalf("expected one dial to %v, got err=%v dialed=%v", tc.want, err, n.dialed)
			}
		})
	}
}

func TestTailnetDialerFallsBackToIPv6WhenIPv4Fails(t *testing.T) {
	n := newTailnet(nodeIP4, nodeIP6)
	n.hosts["peer"] = []netip.Addr{peerIP4, peerIP6}
	connect := n.netstack
	n.netstack = func(dst netip.AddrPort) (net.Conn, error) {
		if dst.Addr().Is4() {
			return nil, errors.New("connection refused")
		}
		return connect(dst)
	}
	if _, err := n.dial("peer:80"); err != nil {
		t.Fatal(err)
	}
	// Without a usable IPv6 address, the IPv4 failure is what gets reported.
	n.hosts["peer"] = []netip.Addr{peerIP4}
	if _, err := n.dial("peer:80"); err == nil || err.Error() != "connection refused" {
		t.Fatalf("expected the IPv4 error, got %v", err)
	}
}

func TestTailnetDialerRejectsUnexpectedSourceAddress(t *testing.T) {
	for _, local := range []string{"127.0.0.1:40000", "100.64.0.9:40000", "", "pipe", "100.64.0.1", "[::1:40000"} {
		n := newTailnet(nodeIP4, netip.Addr{})
		conn := &addrConn{local: textAddr(local)}
		n.netstack = func(netip.AddrPort) (net.Conn, error) { return conn, nil }
		if _, err := n.dial("100.64.0.2:80"); !errors.Is(err, errNotTailnet) {
			t.Errorf("local address %q: expected refusal, got %v", local, err)
		}
		if !conn.closed.Load() {
			t.Errorf("local address %q: connection was left open", local)
		}
	}
}

func TestTailnetDialerFollowsNodeAddressChanges(t *testing.T) {
	n := newTailnet(nodeIP4, netip.Addr{})
	if _, err := n.dial("100.64.0.2:80"); err != nil {
		t.Fatal(err)
	}
	n.ip4 = netip.MustParseAddr("100.64.0.77")
	if _, err := n.dial("100.64.0.2:80"); err != nil {
		t.Fatalf("expected the new node address to be accepted: %v", err)
	}
	// The address changes while connecting, so the connection's source is no longer this node's.
	connect := n.netstack
	n.netstack = func(dst netip.AddrPort) (net.Conn, error) {
		conn, err := connect(dst)
		n.ip4 = netip.MustParseAddr("100.64.0.78")
		return conn, err
	}
	if _, err := n.dial("100.64.0.2:80"); !errors.Is(err, errNotTailnet) {
		t.Fatalf("expected a stale source address to be refused, got %v", err)
	}
}
