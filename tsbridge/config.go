package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

const (
	defaultHostname    = "tailscale-minecraft"
	maxConfigFileBytes = 1 << 20 // 1 MiB
	maxHostnameLen     = 63
	maxTargetHostLen   = 253
)

var (
	hostLabelRE    = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	numericLabelRE = regexp.MustCompile(`^[0-9]+$|^0[xX][0-9A-Fa-f]*$`)
	tsKeyTokenRE   = regexp.MustCompile(`tskey-[A-Za-z0-9_-]+`)
	// Everything after the host of a logged URL is dropped: interactive login URLs are credentials, and their
	// paths differ between control servers (Tailscale "/a/...", Headscale "/register/...").
	urlPathRE         = regexp.MustCompile(`(?i)\b(https?://[^\s/?#"'<>]+)[/?#][^\s"'<>]+`)
	sensitiveAssignRE = regexp.MustCompile(`(?i)\b(AuthKey|TS_AUTHKEY|auth_key)\b[\s"'` + "`" + `]*[:=].*`)
)

// tsnetStateFiles are the files tsnet opens by path in its state directory. The two log files are opened
// read-write and truncated on rotation, so a link in their place would destroy its target.
var tsnetStateFiles = []string{
	"tailscaled.state",
	"tailscaled.log.conf",
	"tailscaled.log1.txt",
	"tailscaled.log2.txt",
}

// RuntimeConfig is the canonical JSON snapshot written by the Java wrapper with 0600 permissions.
type RuntimeConfig struct {
	Hostname   string       `json:"hostname"`
	StateDir   string       `json:"stateDir"`
	AuthKey    string       `json:"authKey"`
	ControlURL string       `json:"controlUrl"`
	Ephemeral  bool         `json:"ephemeral"`
	Forwards   []TCPForward `json:"forwards"`
	InboundTCP []InboundTCP `json:"inboundTcp,omitempty"`
	InboundUDP []InboundUDP `json:"inboundUdp,omitempty"`
}

// TCPForward describes one strictly outbound loopback -> tailnet TCP forward.
type TCPForward struct {
	BindAddress string `json:"bindAddress"`
	Target      string `json:"target"`
}

// InboundTCP describes one opt-in tailnet -> loopback TCP forward.
type InboundTCP struct {
	ListenPort int    `json:"listenPort"`
	Target     string `json:"target"`
}

// InboundUDP describes one opt-in tailnet -> loopback UDP forward.
type InboundUDP struct {
	ListenPort int    `json:"listenPort"`
	Target     string `json:"target"`
}

// loadAndValidateConfig opens path without following a symlink, parses strict JSON, and validates
// all loopback-only invariants, then prepares the private state directory, which must lie
// beneath the directory holding the config. Errors never echo authKey or raw config text.
func loadAndValidateConfig(path string) (*RuntimeConfig, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("config path is required")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, errors.New("config path could not be resolved")
	}
	configRoot := filepath.Dir(path)

	raw, err := readRegularFileNoFollow(path, maxConfigFileBytes)
	if err != nil {
		return nil, err
	}

	var cfg RuntimeConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		// Never include raw JSON syntax error text, which might echo secret snippets.
		return nil, errors.New("runtime config is not valid JSON matching the tsbridge schema")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("runtime config contains unexpected trailing data")
	}

	if err := validateConfig(&cfg, configRoot); err != nil {
		return nil, err
	}
	// Last, so an invalid config never touches the filesystem.
	if err := prepareStateDir(configRoot, cfg.StateDir); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// readRegularFileNoFollow reads path through a single handle that openPrivateFile has already vetted, so the
// file cannot be swapped between the checks and the read.
func readRegularFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	f, err := openPrivateFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, errors.New("failed to read runtime config file")
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("runtime config file exceeds maximum allowed size")
	}
	return data, nil
}

// validateConfig validates and normalizes cfg without touching the filesystem.
func validateConfig(cfg *RuntimeConfig, configRoot string) error {
	if cfg == nil {
		return errors.New("config must not be nil")
	}

	// Hostname
	cfg.Hostname = strings.TrimSpace(cfg.Hostname)
	if cfg.Hostname == "" {
		cfg.Hostname = defaultHostname
	}
	if len(cfg.Hostname) > maxHostnameLen || !hostLabelRE.MatchString(cfg.Hostname) {
		return errors.New("hostname must be a valid single DNS label (1-63 ASCII letters, digits, or hyphens)")
	}
	cfg.Hostname = strings.ToLower(cfg.Hostname)

	// AuthKey (optional when persisted state exists, must not contain whitespace or control chars)
	cfg.AuthKey = strings.TrimSpace(cfg.AuthKey)
	if cfg.AuthKey != "" {
		if hasControlOrWhitespace(cfg.AuthKey) {
			return errors.New("authKey must not contain whitespace or control characters")
		}
		if looksLikePlaceholder(cfg.AuthKey) {
			return errors.New("authKey is still a placeholder value")
		}
	}

	// ControlURL (optional; when set must be https:// with a valid host and no userinfo/query/fragment)
	cfg.ControlURL = strings.TrimSpace(cfg.ControlURL)
	if cfg.ControlURL != "" {
		u, err := url.Parse(cfg.ControlURL)
		if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
			return errors.New("controlUrl must be a valid https:// URL")
		}
		if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("controlUrl must not contain userinfo, query parameters, or fragments")
		}
		if hasControlOrWhitespace(cfg.ControlURL) {
			return errors.New("controlUrl must not contain whitespace or control characters")
		}
		if err := validateURLHost(u); err != nil {
			return err
		}
	}

	// StateDir (must be an absolute path strictly beneath configRoot; see prepareStateDir)
	cfg.StateDir = strings.TrimSpace(cfg.StateDir)
	if cfg.StateDir == "" {
		return errors.New("stateDir is required")
	}
	if hasControlChars(cfg.StateDir) {
		return errors.New("stateDir must not contain control characters")
	}
	if !filepath.IsAbs(cfg.StateDir) {
		return errors.New("stateDir must be an absolute path")
	}
	cfg.StateDir = filepath.Clean(cfg.StateDir)
	if _, err := relativeStateDir(configRoot, cfg.StateDir); err != nil {
		return err
	}

	// Forwards (strict numeric loopback bind only, no duplicates, valid non-loopback non-unspecified target)
	seenBinds := make(map[string]struct{}, len(cfg.Forwards))
	for i := range cfg.Forwards {
		bindNorm, _, err := parseLoopbackBind(cfg.Forwards[i].BindAddress)
		if err != nil {
			return fmt.Errorf("forwards[%d].bindAddress: %w", i, err)
		}
		if _, dup := seenBinds[bindNorm]; dup {
			return fmt.Errorf("forwards[%d].bindAddress: duplicate loopback bind address %s", i, bindNorm)
		}
		seenBinds[bindNorm] = struct{}{}
		cfg.Forwards[i].BindAddress = bindNorm

		targetNorm, err := parseTailnetTarget(cfg.Forwards[i].Target)
		if err != nil {
			return fmt.Errorf("forwards[%d].target: %w", i, err)
		}
		cfg.Forwards[i].Target = targetNorm
	}

	// Inbound TCP (strict numeric loopback target only, so peers cannot reach the host's LAN; no duplicate ports)
	seenTCPPorts := make(map[int]struct{}, len(cfg.InboundTCP))
	for i := range cfg.InboundTCP {
		port := cfg.InboundTCP[i].ListenPort
		if port < 1 || port > 65535 {
			return fmt.Errorf("inboundTcp[%d].listenPort: must be between 1 and 65535", i)
		}
		if _, dup := seenTCPPorts[port]; dup {
			return fmt.Errorf("inboundTcp[%d].listenPort: duplicate listen port %d", i, port)
		}
		seenTCPPorts[port] = struct{}{}

		target, err := parseLoopbackAddrPort(cfg.InboundTCP[i].Target)
		if err != nil {
			return fmt.Errorf("inboundTcp[%d].target: %w", i, err)
		}
		cfg.InboundTCP[i].Target = target.String()
	}

	// Inbound UDP (strict numeric loopback target only, so peers cannot reach the host's LAN; no duplicate ports)
	seenUDPPorts := make(map[int]struct{}, len(cfg.InboundUDP))
	for i := range cfg.InboundUDP {
		port := cfg.InboundUDP[i].ListenPort
		if port < 1 || port > 65535 {
			return fmt.Errorf("inboundUdp[%d].listenPort: must be between 1 and 65535", i)
		}
		if _, dup := seenUDPPorts[port]; dup {
			return fmt.Errorf("inboundUdp[%d].listenPort: duplicate listen port %d", i, port)
		}
		seenUDPPorts[port] = struct{}{}

		target, err := parseLoopbackAddrPort(cfg.InboundUDP[i].Target)
		if err != nil {
			return fmt.Errorf("inboundUdp[%d].target: %w", i, err)
		}
		cfg.InboundUDP[i].Target = target.String()
	}

	return nil
}

// parseLoopbackBind enforces numeric loopback (127.0.0.0/8 or [::1]) with port 1..65535.
// Returns canonical "host:port" string and the network ("tcp4" or "tcp6").
func parseLoopbackBind(raw string) (string, string, error) {
	ap, err := parseLoopbackAddrPort(raw)
	if err != nil {
		return "", "", err
	}
	network := "tcp4"
	if ap.Addr().Is6() {
		network = "tcp6"
	}
	return ap.String(), network, nil
}

// parseLoopbackAddrPort parses a numeric loopback address (127.0.0.0/8 or [::1]) with port 1..65535.
func parseLoopbackAddrPort(raw string) (netip.AddrPort, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasControlOrWhitespace(trimmed) {
		return netip.AddrPort{}, errors.New("must be a numeric loopback IP:port (127.0.0.0/8 or [::1])")
	}
	ap, err := netip.ParseAddrPort(trimmed)
	if err != nil {
		return netip.AddrPort{}, errors.New("must be a numeric loopback IP:port (127.0.0.0/8 or [::1])")
	}
	addr := ap.Addr()
	if addr.Is4In6() || addr.Zone() != "" {
		return netip.AddrPort{}, errors.New("IPv4-mapped IPv6 and zoned IPv6 addresses are not permitted")
	}
	if !addr.IsLoopback() {
		return netip.AddrPort{}, errors.New("must be strictly a numeric loopback address (127.0.0.0/8 or [::1])")
	}
	// ParseAddrPort accepts leading zeros in the port.
	if _, err := parseStrictPort(trimmed[strings.LastIndexByte(trimmed, ':')+1:]); err != nil {
		return netip.AddrPort{}, err
	}
	return ap, nil
}

// parseTailnetTarget validates an outbound tailnet target (IPv4:port, [IPv6]:port, or hostname:port).
// Rejects unspecified (0.0.0.0, ::) and loopback/localhost targets to prevent accidental local loops.
func parseTailnetTarget(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || hasControlOrWhitespace(trimmed) {
		return "", errors.New("must be a valid host:port or IP:port")
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil || host == "" {
		return "", errors.New("must be a valid host:port or IP:port")
	}
	port, err := parseStrictPort(portStr)
	if err != nil {
		return "", err
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Is4In6() || addr.Zone() != "" {
			return "", errors.New("IPv4-mapped IPv6 and zoned IPv6 targets are not permitted")
		}
		if addr.IsUnspecified() || addr.IsLoopback() {
			return "", errors.New("target must not be an unspecified or loopback address")
		}
		return netip.AddrPortFrom(addr, port).String(), nil
	}

	if err := validateHostname(host); err != nil {
		return "", err
	}
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return "", errors.New("target must not be localhost")
	}
	return net.JoinHostPort(lower, strconv.Itoa(int(port))), nil
}

func validateURLHost(u *url.URL) error {
	host := u.Hostname()
	if host == "" {
		return errors.New("controlUrl must include a valid hostname or IP")
	}
	if portStr := u.Port(); portStr != "" {
		if _, err := parseStrictPort(portStr); err != nil {
			return errors.New("controlUrl port must be between 1 and 65535")
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Is4In6() || addr.Zone() != "" || addr.IsUnspecified() {
			return errors.New("controlUrl host IP is invalid")
		}
		return nil
	}
	if err := validateHostname(host); err != nil {
		return errors.New("controlUrl host is not a valid hostname or IP")
	}
	return nil
}

func validateHostname(host string) error {
	if len(host) == 0 || len(host) > maxTargetHostLen {
		return errors.New("invalid hostname length")
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !hostLabelRE.MatchString(label) {
			return errors.New("invalid hostname syntax")
		}
	}
	if numericLabelRE.MatchString(labels[len(labels)-1]) {
		return errors.New("hostname must not end with a numeric label")
	}
	return nil
}

func parseStrictPort(s string) (uint16, error) {
	if len(s) == 0 || len(s) > 5 || (len(s) > 1 && s[0] == '0') {
		return 0, errors.New("port must be a decimal integer between 1 and 65535")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("port must be a decimal integer between 1 and 65535")
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 1 || v > 65535 {
		return 0, errors.New("port must be between 1 and 65535")
	}
	return uint16(v), nil
}

// relativeStateDir returns stateDir relative to configRoot, or an error unless it is strictly beneath it.
func relativeStateDir(configRoot, stateDir string) (string, error) {
	rel, err := filepath.Rel(configRoot, stateDir)
	if err != nil || rel == "." || !filepath.IsLocal(rel) {
		return "", errors.New("stateDir must be strictly inside the directory containing the runtime config")
	}
	return rel, nil
}

// prepareStateDir creates stateDir beneath configRoot if needed, makes it private, and then verifies what is
// already in it. Every component is opened relative to its parent's handle and compared with what was
// inspected, so a component replaced by a link is never created in, chmodded, or accepted.
func prepareStateDir(configRoot, stateDir string) error {
	rel, err := relativeStateDir(configRoot, stateDir)
	if err != nil {
		return err
	}
	dir, err := os.OpenRoot(configRoot)
	if err != nil {
		return errors.New("runtime config directory could not be opened")
	}
	defer func() { dir.Close() }()

	for _, name := range strings.Split(rel, string(filepath.Separator)) {
		next, err := openChildDir(dir, name)
		if err != nil {
			return err
		}
		dir.Close()
		dir = next
	}

	handle, err := dir.Open(".")
	if err != nil {
		return errors.New("stateDir could not be opened")
	}
	defer handle.Close()
	// Restrict to the owner before looking inside, so other users cannot change what is about to be checked.
	// Windows only has a read-only attribute; privacy there comes from inherited ACLs.
	if runtime.GOOS != "windows" {
		if err := handle.Chmod(0o700); err != nil {
			return errors.New("failed to restrict stateDir permissions")
		}
	}
	return verifyStateDirEntries(dir, handle)
}

// openChildDir opens the directory name inside parent, creating it if missing and refusing links.
func openChildDir(parent *os.Root, name string) (*os.Root, error) {
	info, err := parent.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		if err := parent.Mkdir(name, 0o700); err != nil {
			return nil, errors.New("failed to create private stateDir")
		}
		info, err = parent.Lstat(name)
	}
	if err != nil {
		return nil, errors.New("stateDir could not be inspected")
	}
	// Windows junctions and other reparse points are reported as irregular rather than as symlinks.
	if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return nil, errors.New("stateDir must not be or traverse a symbolic link")
	}
	if !info.IsDir() {
		return nil, errors.New("stateDir must be a directory")
	}
	child, err := parent.OpenRoot(name)
	if err != nil {
		return nil, errors.New("stateDir could not be opened")
	}
	if opened, err := child.Stat("."); err != nil || !os.SameFile(info, opened) {
		child.Close()
		return nil, errors.New("stateDir changed while it was being opened")
	}
	return child, nil
}

// verifyStateDirEntries requires tsnetStateFiles to be regular files if they exist, and rejects links (including
// hard links) and special files under any other name, since tsnet also keeps profile data and similar in this
// directory. Opening a FIFO, for one, would block startup forever. handle is root's own directory.
func verifyStateDirEntries(root *os.Root, handle *os.File) error {
	entries, err := handle.ReadDir(-1)
	if err != nil {
		return errors.New("stateDir could not be read")
	}
	for _, entry := range entries {
		// Names are compared case-insensitively for Windows.
		managed := slices.ContainsFunc(tsnetStateFiles, func(name string) bool {
			return strings.EqualFold(name, entry.Name())
		})
		if entry.IsDir() && !managed {
			continue
		}
		if entry.Type().IsRegular() {
			// Writing to a hard-linked file also changes it under its other names, which may be outside stateDir.
			links, err := hardLinkCount(root, entry.Name())
			if errors.Is(err, os.ErrNotExist) {
				continue // A temporary file that was just removed.
			}
			if err != nil {
				return fmt.Errorf("stateDir entry %q could not be inspected", entry.Name())
			}
			if links > 1 {
				return fmt.Errorf("stateDir entry %q must not have other hard links", entry.Name())
			}
			continue
		}
		return fmt.Errorf("stateDir entry %q must be a regular file, not a link, directory, or special file", entry.Name())
	}
	return nil
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func hasControlOrWhitespace(s string) bool {
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func looksLikePlaceholder(key string) bool {
	upper := strings.ToUpper(key)
	return strings.Contains(upper, "REPLACE_WITH") ||
		strings.Contains(upper, "YOUR_AUTH") ||
		strings.Contains(upper, "CHANGEME") ||
		upper == "PLACEHOLDER"
}

// redactSecrets removes exact configured secrets, Tailscale key tokens, and URL paths from log lines.
func redactSecrets(line string, secrets []string) string {
	out := line
	for _, s := range secrets {
		if s != "" && strings.Contains(out, s) {
			out = strings.ReplaceAll(out, s, "[REDACTED]")
		}
	}
	out = urlPathRE.ReplaceAllString(out, "$1/[REDACTED]")
	out = tsKeyTokenRE.ReplaceAllString(out, "[REDACTED]")
	out = sensitiveAssignRE.ReplaceAllString(out, "$1 = [REDACTED]")
	return out
}
