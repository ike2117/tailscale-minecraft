package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
)

const (
	startupTimeout = 90 * time.Second
	loginRequired  = "Tailscale login required: AuthKey is missing, invalid, or expired, or the saved node has expired. " +
		"Interactive login URLs are not logged; see \"Unattended Authentication Recovery\" in the README."
)

func main() {
	os.Exit(run())
}

// cancelOnEOF calls cancel once r reaches EOF. The supervisor holds the other end of the stdin pipe, so
// EOF means it exited, even if it was killed and could not stop this process.
func cancelOnEOF(r io.Reader, cancel func()) {
	_, _ = io.Copy(io.Discard, r)
	cancel()
}

// backendLogf adapts logf for tsnet's backend logs so they do not flood the server console: "[v1]" and
// "[v2]" verbose lines are dropped and repeated messages are rate limited, as tailscaled does by default.
func backendLogf(logf logger.Logf) logger.Logf {
	limited := logger.RateLimitedFn(func(format string, args ...any) {
		logf("DEBUG: "+format, args...)
	}, 5*time.Second, 5, 100)
	return func(format string, args ...any) {
		// The level tag may follow a component prefix, as in "control: [v1] ...".
		if strings.HasPrefix(format, "[v\x00JSON]") || strings.Contains(format, "[v1]") || strings.Contains(format, "[v2]") {
			return
		}
		limited(format, args...)
	}
}

// userLogf adapts logf for tsnet's user-facing messages. The interactive login prompt, which tsnet repeats
// every few seconds, is replaced by a single fixed message: whoever opens its URL can claim the node, and server
// logs are widely shared.
func userLogf(logf logger.Logf) logger.Logf {
	var once sync.Once
	return func(format string, args ...any) {
		if strings.HasPrefix(format, "To start this tsnet server") {
			once.Do(func() { logf("%s", loginRequired) })
			return
		}
		logf(format, args...)
	}
}

func readyMessage(cfg *RuntimeConfig) string {
	var parts []string
	if n := len(cfg.Forwards); n > 0 {
		parts = append(parts, fmt.Sprintf("%d loopback TCP forward(s) active", n))
	}
	if n := len(cfg.InboundTCP); n > 0 {
		parts = append(parts, fmt.Sprintf("%d inbound TCP port(s) open to the tailnet", n))
	}
	if n := len(cfg.InboundUDP); n > 0 {
		parts = append(parts, fmt.Sprintf("%d inbound UDP port(s) open to the tailnet", n))
	}
	if len(parts) == 0 {
		return "tsbridge ready with 0 configured forwards"
	}
	if len(cfg.Forwards) > 0 {
		msg := fmt.Sprintf("tsbridge ready (%s)", parts[0])
		if len(parts) > 1 {
			msg += "; " + strings.Join(parts[1:], "; ")
		}
		return msg
	}
	return "tsbridge ready; " + strings.Join(parts, "; ")
}

// tailnetInbound opens the tailnet listeners of both inbound forward types. *tsnet.Server implements it.
type tailnetInbound interface {
	TCPListener
	PacketListener
}

// startInboundForwarders starts the configured inbound TCP and UDP forwards and returns a function that closes them.
// If any of them fails to start, everything already started is closed again. peerAPIURLs are the URLs of the node's own
// PeerAPI, whose TCP ports cannot be forwarded.
func startInboundForwarders(
	tailnet tailnetInbound,
	cfg *RuntimeConfig,
	logf logger.Logf,
	peerAPIURLs []string,
	nodeIPs ...netip.Addr,
) (cleanup func(), err error) {
	if err := checkPeerAPIConflict(cfg.InboundTCP, peerAPIURLs, nodeIPs); err != nil {
		return nil, fmt.Errorf("failed to start inbound TCP forwards: %w", err)
	}
	var closers []func()
	closeAll := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
	}
	if len(cfg.InboundTCP) > 0 {
		inboundTCP := NewTCPInboundForwarder(tailnet, logf)
		if err := inboundTCP.Start(cfg.InboundTCP, nodeIPs...); err != nil {
			inboundTCP.Close()
			return nil, fmt.Errorf("failed to start inbound TCP forwards: %w", err)
		}
		closers = append(closers, inboundTCP.Close)
	}
	if len(cfg.InboundUDP) > 0 {
		inboundUDP := NewUDPForwarder(tailnet, logf)
		if err := inboundUDP.Start(cfg.InboundUDP, nodeIPs...); err != nil {
			inboundUDP.Close()
			closeAll()
			return nil, fmt.Errorf("failed to start inbound UDP forwards: %w", err)
		}
		closers = append(closers, inboundUDP.Close)
	}
	return closeAll, nil
}

// run returns the process exit code, so deferred cleanup also runs on failures.
func run() int {
	var configPath string
	var exitOnStdinClose bool
	flag.StringVar(&configPath, "config", "", "path to validated private tsbridge runtime JSON config")
	flag.StringVar(&configPath, "c", "", "shorthand for -config")
	flag.BoolVar(&exitOnStdinClose, "exit-on-stdin-close", false, "shut down when stdin is closed (used by the Java supervisor)")
	flag.Parse()

	if configPath == "" {
		fmt.Fprintln(os.Stderr, "tsbridge: -config <path> is required")
		return 2
	}

	cfg, err := loadAndValidateConfig(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tsbridge: invalid configuration: %v\n", err)
		return 2
	}
	if len(cfg.InboundTCP) > 0 {
		setInboundTCPKeepalive() // Before anything below starts a goroutine, as envknob.Setenv requires.
	}

	var secrets []string
	if cfg.AuthKey != "" {
		secrets = append(secrets, cfg.AuthKey)
	}

	logf := func(format string, args ...any) {
		msg := redactSecrets(fmt.Sprintf(format, args...), secrets)
		fmt.Fprintf(os.Stdout, "%s\n", msg)
	}
	errLogf := func(format string, args ...any) {
		msg := redactSecrets(fmt.Sprintf(format, args...), secrets)
		fmt.Fprintf(os.Stderr, "%s\n", msg)
	}

	// If the supervisor was killed, stdout and stderr are broken pipes. By default Go would die on the first
	// shutdown message, before the node is closed.
	signal.Ignore(syscall.SIGPIPE)

	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	if exitOnStdinClose {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer cancel()
		go cancelOnEOF(os.Stdin, cancel)
	}

	// Userspace tsnet node, strictly outbound by default: tsbridge NEVER calls srv.ListenTLS,
	// srv.ListenFunnel, or srv.ListenService, and calls srv.Listen / srv.ListenPacket only for
	// configured inbound TCP / UDP forwards.
	srv := &tsnet.Server{
		Hostname:   cfg.Hostname,
		Dir:        cfg.StateDir,
		AuthKey:    cfg.AuthKey,
		ControlURL: cfg.ControlURL,
		Ephemeral:  cfg.Ephemeral,
		Logf:       backendLogf(errLogf),
		UserLogf:   userLogf(logf),
	}
	defer func() {
		if closeErr := srv.Close(); closeErr != nil {
			errLogf("error closing tsnet server: %v", closeErr)
		}
	}()

	logf("bringing up userspace Tailscale node (hostname=%s, ephemeral=%t)", cfg.Hostname, cfg.Ephemeral)
	upCtx, cancelUp := context.WithTimeout(ctx, startupTimeout)
	status, err := srv.Up(upCtx)
	cancelUp()
	if err != nil {
		if ctx.Err() != nil {
			logf("shutdown requested during startup")
			return 0
		}
		errLogf("failed to bring up Tailscale node: %v", err)
		return 1
	}

	if status != nil && len(status.TailscaleIPs) > 0 {
		logf("Tailscale node up (ips=%v)", status.TailscaleIPs)
	} else {
		logf("Tailscale node up")
	}

	netstack, ok := srv.Sys().Dialer.GetOK()
	if !ok {
		errLogf("tsnet did not provide a dialer")
		return 1
	}
	forwarder := NewForwarder(tailnetDialer{dialer: netstack, nodeIPs: srv.TailscaleIPs}, logf)
	if err := forwarder.Start(ctx, cfg.Forwards); err != nil {
		errLogf("failed to start loopback forwards: %v", err)
		return 1
	}
	defer forwarder.Close()

	if len(cfg.InboundTCP) > 0 || len(cfg.InboundUDP) > 0 {
		var peerAPIURLs []string
		if status != nil && status.Self != nil {
			peerAPIURLs = status.Self.PeerAPIURL
		}
		ip4, ip6 := srv.TailscaleIPs()
		closeInbound, err := startInboundForwarders(srv, cfg, logf, peerAPIURLs, ip4, ip6)
		if err != nil {
			errLogf("%v", err)
			return 1
		}
		defer closeInbound()
	}

	logf("%s", readyMessage(cfg))

	<-ctx.Done()
	logf("shutdown signal received; closing listeners and Tailscale node")
	return 0
}
