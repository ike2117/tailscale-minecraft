package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestInteractiveLoginURLsAreNeverLogged(t *testing.T) {
	var lines []string
	logf := func(format string, args ...any) {
		lines = append(lines, redactSecrets(fmt.Sprintf(format, args...), nil))
	}

	// Messages tsnet v1.106.8 logs for a node that has no usable key or whose key expired.
	user := userLogf(logf)
	for range 3 {
		user("To start this tsnet server, restart with TS_AUTHKEY set, or go to: %s", "https://login.tailscale.com/a/s3cret")
	}
	if len(lines) != 1 || lines[0] != loginRequired {
		t.Fatalf("expected one fixed login diagnostic, got %q", lines)
	}
	backend := backendLogf(logf)
	backend("AuthURL is %v", "https://login.tailscale.com/a/s3cret")
	backend("control: AuthURL is %v", "https://headscale.example.com:8443/register/s3cret")
	backend("netmap: control says to open URL %v; opening...", "https://login.tailscale.com?next=s3cret")
	user("AuthLoop: state is %v; done", "Running")

	all := strings.Join(lines, "\n")
	if strings.Contains(all, "s3cret") {
		t.Fatalf("login URL leaked: %s", all)
	}
	for _, want := range []string{"https://login.tailscale.com/[REDACTED]", "https://headscale.example.com:8443/[REDACTED]", "state is Running"} {
		if !strings.Contains(all, want) {
			t.Fatalf("expected %q in: %s", want, all)
		}
	}
}

func TestBackendLogfDropsVerboseAndRepeatedLines(t *testing.T) {
	var lines []string
	logf := backendLogf(func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	})
	logf("[v1] noisy %d", 1)
	logf("control: [v2] noisier")
	logf("health ok")
	if len(lines) != 1 || lines[0] != "DEBUG: health ok" {
		t.Fatalf("unexpected lines: %q", lines)
	}
	for i := 0; i < 100; i++ {
		logf("retrying %d", i)
	}
	if len(lines) > 10 || !strings.HasPrefix(lines[1], "DEBUG: retrying 0") {
		t.Fatalf("expected repeated messages to be rate limited, got %d lines", len(lines))
	}
}

func TestReadyMessageCountsAllForwardTypes(t *testing.T) {
	out := make([]TCPForward, 2)
	inTCP := make([]InboundTCP, 1)
	inUDP := make([]InboundUDP, 3)
	for want, cfg := range map[string]RuntimeConfig{
		"tsbridge ready with 0 configured forwards":                                                                                               {},
		"tsbridge ready (2 loopback TCP forward(s) active)":                                                                                       {Forwards: out},
		"tsbridge ready; 1 inbound TCP port(s) open to the tailnet":                                                                               {InboundTCP: inTCP},
		"tsbridge ready; 3 inbound UDP port(s) open to the tailnet":                                                                               {InboundUDP: inUDP},
		"tsbridge ready; 1 inbound TCP port(s) open to the tailnet; 3 inbound UDP port(s) open to the tailnet":                                    {InboundTCP: inTCP, InboundUDP: inUDP},
		"tsbridge ready (2 loopback TCP forward(s) active); 1 inbound TCP port(s) open to the tailnet":                                            {Forwards: out, InboundTCP: inTCP},
		"tsbridge ready (2 loopback TCP forward(s) active); 3 inbound UDP port(s) open to the tailnet":                                            {Forwards: out, InboundUDP: inUDP},
		"tsbridge ready (2 loopback TCP forward(s) active); 1 inbound TCP port(s) open to the tailnet; 3 inbound UDP port(s) open to the tailnet": {Forwards: out, InboundTCP: inTCP, InboundUDP: inUDP},
	} {
		if got := readyMessage(&cfg); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

type fakeDualTailnet struct {
	fakeTCPTailnet
	fakeTailnet
}

func TestStartInboundForwardersSharedPortAndPartialFailure(t *testing.T) {
	t.Run("opens nothing when empty", func(t *testing.T) {
		dual := &fakeDualTailnet{}
		cleanup, err := startInboundForwarders(dual, &RuntimeConfig{}, t.Logf, nil, nodeIP4, nodeIP6)
		if err != nil {
			t.Fatal(err)
		}
		cleanup()
		if len(dual.fakeTCPTailnet.calls) != 0 || len(dual.fakeTailnet.calls) != 0 {
			t.Fatalf("expected zero listeners, got tcp=%q udp=%q", dual.fakeTCPTailnet.calls, dual.fakeTailnet.calls)
		}
	})

	t.Run("allows same port for TCP and UDP", func(t *testing.T) {
		dual := &fakeDualTailnet{}
		cfg := &RuntimeConfig{
			InboundTCP: []InboundTCP{{ListenPort: 19132, Target: "127.0.0.1:19132"}},
			InboundUDP: []InboundUDP{{ListenPort: 19132, Target: "127.0.0.1:19132"}},
		}
		cleanup, err := startInboundForwarders(dual, cfg, t.Logf, nil, nodeIP4, nodeIP6)
		if err != nil {
			t.Fatal(err)
		}
		cleanup()
		if !slices.Equal(dual.fakeTCPTailnet.calls, []string{"tcp4 100.64.0.1:19132", "tcp6 [fd7a:115c:a1e0::1]:19132"}) {
			t.Fatalf("unexpected TCP calls: %q", dual.fakeTCPTailnet.calls)
		}
		if !slices.Equal(dual.fakeTailnet.calls, []string{"udp4 100.64.0.1:19132", "udp6 [fd7a:115c:a1e0::1]:19132"}) {
			t.Fatalf("unexpected UDP calls: %q", dual.fakeTailnet.calls)
		}
		for i, ln := range dual.fakeTCPTailnet.listeners {
			if !ln.closed.Load() {
				t.Errorf("TCP listener %d left open after cleanup", i)
			}
		}
		for i, c := range dual.fakeTailnet.conns {
			if !c.closed {
				t.Errorf("UDP listener %d left open after cleanup", i)
			}
		}
	})

	t.Run("TCP failure closes earlier TCP listeners and opens no UDP", func(t *testing.T) {
		dual := &fakeDualTailnet{fakeTCPTailnet: fakeTCPTailnet{failOn: 2}}
		cfg := &RuntimeConfig{
			InboundTCP: []InboundTCP{{ListenPort: 19132, Target: "127.0.0.1:19132"}},
			InboundUDP: []InboundUDP{{ListenPort: 19132, Target: "127.0.0.1:19132"}},
		}
		if _, err := startInboundForwarders(dual, cfg, t.Logf, nil, nodeIP4, nodeIP6); err == nil {
			t.Fatal("expected TCP startup failure")
		}
		if len(dual.fakeTCPTailnet.listeners) != 1 || !dual.fakeTCPTailnet.listeners[0].closed.Load() {
			t.Error("the first TCP listener was not closed")
		}
		if len(dual.fakeTailnet.calls) != 0 {
			t.Errorf("unexpected UDP calls: %q", dual.fakeTailnet.calls)
		}
	})

	t.Run("UDP failure closes already-started TCP listeners", func(t *testing.T) {
		dual := &fakeDualTailnet{
			fakeTailnet: fakeTailnet{failOn: 2},
		}
		cfg := &RuntimeConfig{
			InboundTCP: []InboundTCP{{ListenPort: 19132, Target: "127.0.0.1:19132"}},
			InboundUDP: []InboundUDP{{ListenPort: 19132, Target: "127.0.0.1:19132"}},
		}
		if _, err := startInboundForwarders(dual, cfg, t.Logf, nil, nodeIP4, nodeIP6); err == nil {
			t.Fatal("expected UDP startup failure")
		}
		if len(dual.fakeTCPTailnet.listeners) != 2 {
			t.Fatalf("expected 2 TCP listeners opened before UDP failure, got %d", len(dual.fakeTCPTailnet.listeners))
		}
		for i, ln := range dual.fakeTCPTailnet.listeners {
			if !ln.closed.Load() {
				t.Errorf("TCP listener %d was not closed after UDP failure", i)
			}
		}
		for i, c := range dual.fakeTailnet.conns {
			if !c.closed {
				t.Errorf("UDP listener %d was not closed after partial UDP failure", i)
			}
		}
	})
}

func TestStartInboundForwardersRejectsPeerAPIPort(t *testing.T) {
	// Different ports per family, so each case can only match the URL it names.
	peerAPIURLs := []string{"http://100.64.0.1:40004", "http://[fd7a:115c:a1e0::1]:40006"}
	const target = "127.0.0.1:19132"
	for _, tc := range []struct {
		name     string
		cfg      RuntimeConfig
		urls     []string
		conflict string // the PeerAPI address the error must name; empty if startup must succeed
	}{
		{"IPv4 PeerAPI port", RuntimeConfig{InboundTCP: []InboundTCP{{ListenPort: 40004, Target: target}}}, peerAPIURLs, "100.64.0.1:40004"},
		{"IPv6 PeerAPI port", RuntimeConfig{InboundTCP: []InboundTCP{{ListenPort: 40006, Target: target}}}, peerAPIURLs, "[fd7a:115c:a1e0::1]:40006"},
		{"later entry", RuntimeConfig{InboundTCP: []InboundTCP{{ListenPort: 19132, Target: target}, {ListenPort: 40004, Target: target}}}, peerAPIURLs, "100.64.0.1:40004"},
		{"other port", RuntimeConfig{InboundTCP: []InboundTCP{{ListenPort: 19132, Target: target}}}, peerAPIURLs, ""},
		{"same UDP ports", RuntimeConfig{InboundUDP: []InboundUDP{{ListenPort: 40004, Target: target}, {ListenPort: 40006, Target: target}}}, peerAPIURLs, ""},
		{"not this node's address", RuntimeConfig{InboundTCP: []InboundTCP{{ListenPort: 40004, Target: target}}}, []string{"http://100.64.0.2:40004"}, ""},
		{"no PeerAPI", RuntimeConfig{InboundTCP: []InboundTCP{{ListenPort: 40004, Target: target}}}, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dual := &fakeDualTailnet{}
			cleanup, err := startInboundForwarders(dual, &tc.cfg, t.Logf, tc.urls, nodeIP4, nodeIP6)
			calls := len(dual.fakeTCPTailnet.calls) + len(dual.fakeTailnet.calls)
			if tc.conflict == "" {
				if err != nil {
					t.Fatal(err)
				}
				cleanup()
				if want := 2 * (len(tc.cfg.InboundTCP) + len(tc.cfg.InboundUDP)); calls != want {
					t.Fatalf("opened %d listeners, want %d", calls, want)
				}
				return
			}
			if err == nil {
				cleanup()
				t.Fatal("expected the PeerAPI port to be rejected")
			}
			if !strings.Contains(err.Error(), tc.conflict) || !strings.Contains(err.Error(), "choose a different ListenPort") {
				t.Fatalf("error is not actionable: %v", err)
			}
			if calls != 0 {
				t.Fatalf("opened %d listeners despite the conflict", calls)
			}
		})
	}
}

func TestStartInboundForwardersRejectsMalformedPeerAPIURL(t *testing.T) {
	dual := &fakeDualTailnet{}
	cfg := &RuntimeConfig{InboundTCP: []InboundTCP{{ListenPort: 19132, Target: "127.0.0.1:19132"}}}
	for _, raw := range []string{"http://100.64.0.1", "http://%zz"} {
		if _, err := startInboundForwarders(dual, cfg, t.Logf, []string{raw}, nodeIP4); err == nil {
			t.Errorf("expected %q to be rejected", raw)
		}
	}
	if len(dual.fakeTCPTailnet.calls) != 0 {
		t.Errorf("unexpected listeners: %q", dual.fakeTCPTailnet.calls)
	}
}
