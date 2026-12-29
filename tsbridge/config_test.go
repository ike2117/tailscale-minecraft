package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestLoadAndValidateConfigValid(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	cfgPath := filepath.Join(dir, ".tsbridge-runtime.json")

	raw := `{
		"hostname": "MC-Lobby-01",
		"stateDir": "` + filepath.ToSlash(stateDir) + `",
		"authKey": "tskey-auth-k1234567890-abcdef",
		"controlUrl": "https://headscale.example.com:8443",
		"ephemeral": true,
		"forwards": [
			{"bindAddress": "127.0.0.1:25566", "target": "100.64.0.10:25565"},
			{"bindAddress": "[::1]:25567", "target": "db-primary.tail1234.ts.net:5432"}
		]
	}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := loadAndValidateConfig(cfgPath)
	if err != nil {
		t.Fatalf("expected valid config, got error: %v", err)
	}
	if cfg.Hostname != "mc-lobby-01" {
		t.Fatalf("expected lowercased hostname, got %q", cfg.Hostname)
	}
	if !cfg.Ephemeral {
		t.Fatalf("expected ephemeral=true")
	}
	if len(cfg.Forwards) != 2 {
		t.Fatalf("expected 2 forwards, got %d", len(cfg.Forwards))
	}
	if cfg.Forwards[0].BindAddress != "127.0.0.1:25566" || cfg.Forwards[0].Target != "100.64.0.10:25565" {
		t.Fatalf("unexpected forward[0]: %+v", cfg.Forwards[0])
	}
	if cfg.Forwards[1].BindAddress != "[::1]:25567" || cfg.Forwards[1].Target != "db-primary.tail1234.ts.net:5432" {
		t.Fatalf("unexpected forward[1]: %+v", cfg.Forwards[1])
	}

	info, err := os.Lstat(stateDir)
	if err != nil || !info.IsDir() {
		t.Fatalf("expected stateDir to be created as directory: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Fatalf("expected stateDir mode 0700, got %o", info.Mode().Perm())
	}
}

func TestRejectsNonLoopbackAndDuplicateBinds(t *testing.T) {
	cases := []struct {
		name string
		bind string
	}{
		{"wildcard-v4", "0.0.0.0:25566"},
		{"wildcard-v6", "[::]:25566"},
		{"lan-ip", "192.168.1.5:25566"},
		{"tailscale-ip", "100.64.0.1:25566"},
		{"hostname-localhost", "localhost:25566"},
		{"zero-port", "127.0.0.1:0"},
		{"leading-zero-port", "127.0.0.1:025566"},
		{"v4-mapped-v6", "[::ffff:127.0.0.1]:25566"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := parseLoopbackBind(tc.bind); err == nil {
				t.Fatalf("expected bind %q to be rejected", tc.bind)
			}
		})
	}

	dir := t.TempDir()
	cfg := &RuntimeConfig{
		Hostname: "mc-server",
		StateDir: filepath.Join(dir, "state"),
		AuthKey:  "tskey-auth-valid",
		Forwards: []TCPForward{
			{BindAddress: "127.0.0.1:25566", Target: "100.64.0.10:25565"},
			{BindAddress: "127.0.0.1:25566", Target: "100.64.0.11:25565"},
		},
	}
	if err := validateConfig(cfg, dir); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate bind error, got: %v", err)
	}
}

func TestValidatesInboundTCPAndUDP(t *testing.T) {
	dir := t.TempDir()
	validateTCP := func(entries ...InboundTCP) error {
		return validateConfig(&RuntimeConfig{Hostname: "mc", StateDir: filepath.Join(dir, "state"), InboundTCP: entries}, dir)
	}
	validateUDP := func(entries ...InboundUDP) error {
		return validateConfig(&RuntimeConfig{Hostname: "mc", StateDir: filepath.Join(dir, "state"), InboundUDP: entries}, dir)
	}

	if err := validateTCP(
		InboundTCP{ListenPort: 1, Target: "127.0.0.1:19132"},
		InboundTCP{ListenPort: 65535, Target: "127.0.0.1:19132"}, // Targets may repeat.
		InboundTCP{ListenPort: 25565, Target: "[::1]:65535"},
	); err != nil {
		t.Fatalf("expected valid inboundTcp entries, got %v", err)
	}
	if err := validateUDP(
		InboundUDP{ListenPort: 1, Target: "127.0.0.1:19132"},
		InboundUDP{ListenPort: 65535, Target: "127.0.0.1:19132"}, // Targets may repeat.
		InboundUDP{ListenPort: 24454, Target: "[::1]:65535"},
	); err != nil {
		t.Fatalf("expected valid inboundUdp entries, got %v", err)
	}

	// Same port number is allowed in both InboundTCP and InboundUDP (independent port spaces).
	if err := validateConfig(&RuntimeConfig{
		Hostname:   "mc",
		StateDir:   filepath.Join(dir, "state"),
		InboundTCP: []InboundTCP{{ListenPort: 19132, Target: "127.0.0.1:19132"}},
		InboundUDP: []InboundUDP{{ListenPort: 19132, Target: "127.0.0.1:19132"}},
	}, dir); err != nil {
		t.Fatalf("expected shared port across TCP and UDP to be allowed, got %v", err)
	}

	badTargets := []string{
		"", "0.0.0.0:19132", "[::]:19132", "192.168.1.5:19132", "10.0.0.1:19132", "100.64.0.1:19132", "8.8.8.8:19132",
		"[fd7a:115c:a1e0::1]:19132", "[::ffff:127.0.0.1]:19132", "[::1%lo]:19132", "localhost:19132",
		"127.0.0.1", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:019132", "127.1:19132",
	}
	for _, target := range badTargets {
		if err := validateTCP(InboundTCP{ListenPort: 19132, Target: target}); err == nil || !strings.Contains(err.Error(), "inboundTcp[0].target") {
			t.Errorf("inboundTcp target %q: got error %v", target, err)
		}
		if err := validateUDP(InboundUDP{ListenPort: 19132, Target: target}); err == nil || !strings.Contains(err.Error(), "inboundUdp[0].target") {
			t.Errorf("inboundUdp target %q: got error %v", target, err)
		}
	}
	for _, port := range []int{-1, 0, 65536} {
		if err := validateTCP(InboundTCP{ListenPort: port, Target: "127.0.0.1:1"}); err == nil || !strings.Contains(err.Error(), "inboundTcp[0].listenPort") {
			t.Errorf("inboundTcp port %d: got error %v", port, err)
		}
		if err := validateUDP(InboundUDP{ListenPort: port, Target: "127.0.0.1:1"}); err == nil || !strings.Contains(err.Error(), "inboundUdp[0].listenPort") {
			t.Errorf("inboundUdp port %d: got error %v", port, err)
		}
	}
	if err := validateTCP(InboundTCP{ListenPort: 5, Target: "127.0.0.1:1"}, InboundTCP{ListenPort: 5, Target: "127.0.0.1:2"}); err == nil || !strings.Contains(err.Error(), "duplicate listen port 5") {
		t.Errorf("duplicate inboundTcp port: got error %v", err)
	}
	if err := validateUDP(InboundUDP{ListenPort: 5, Target: "127.0.0.1:1"}, InboundUDP{ListenPort: 5, Target: "127.0.0.1:2"}); err == nil || !strings.Contains(err.Error(), "duplicate listen port 5") {
		t.Errorf("duplicate inboundUdp port: got error %v", err)
	}

	// Leading-zero listenPort in raw JSON must also be rejected by strict JSON decoding.
	leadingZeroPath := filepath.Join(dir, "leading-zero.json")
	raw := `{"hostname":"mc","stateDir":"` + filepath.ToSlash(filepath.Join(dir, "state")) + `","inboundTcp":[{"listenPort":019132,"target":"127.0.0.1:19132"}]}`
	if err := os.WriteFile(leadingZeroPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAndValidateConfig(leadingZeroPath); err == nil {
		t.Fatal("expected leading-zero listenPort in JSON to be rejected")
	}
}

func TestRejectsInvalidTargetsAndControlURL(t *testing.T) {
	badTargets := []string{
		"127.0.0.1:25565",
		"[::1]:25565",
		"localhost:25565",
		"sub.localhost:25565",
		"0.0.0.0:25565",
		"[::]:25565",
		"100.64.0.1:0",
		"100.64.0.1:025565",
		"missing-port",
	}
	for _, target := range badTargets {
		if _, err := parseTailnetTarget(target); err == nil {
			t.Fatalf("expected target %q to be rejected", target)
		}
	}

	dir := t.TempDir()
	badURLs := []string{
		"http://headscale.example.com",
		"https://user:pass@headscale.example.com",
		"https://headscale.example.com?foo=bar",
		"https://headscale.example.com#frag",
		"https://0.0.0.0:443",
	}
	for _, u := range badURLs {
		cfg := &RuntimeConfig{
			Hostname:   "mc-server",
			StateDir:   filepath.Join(dir, "state"),
			AuthKey:    "tskey-auth-valid",
			ControlURL: u,
		}
		if err := validateConfig(cfg, dir); err == nil {
			t.Fatalf("expected controlUrl %q to be rejected", u)
		}
	}
}

func TestRejectsSymlinkedConfigAndStateDirAndUnknownFields(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}
	dir := t.TempDir()
	realCfg := filepath.Join(dir, "real.json")
	if err := os.WriteFile(realCfg, []byte(`{"hostname":"mc","stateDir":"`+filepath.Join(dir, "st")+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	linkCfg := filepath.Join(dir, "link.json")
	if err := os.Symlink(realCfg, linkCfg); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAndValidateConfig(linkCfg); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("expected symlink config rejection, got: %v", err)
	}

	realState := filepath.Join(dir, "real-state")
	if err := os.MkdirAll(realState, 0o700); err != nil {
		t.Fatal(err)
	}
	linkState := filepath.Join(dir, "link-state")
	if err := os.Symlink(realState, linkState); err != nil {
		t.Fatal(err)
	}
	if err := prepareStateDir(dir, linkState); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("expected symlink stateDir rejection, got: %v", err)
	}

	unknownCfg := filepath.Join(dir, "unknown.json")
	if err := os.WriteFile(unknownCfg, []byte(`{"hostname":"mc","stateDir":"`+realState+`","inboundListen":":80"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAndValidateConfig(unknownCfg); err == nil {
		t.Fatal("expected unknown JSON field to be rejected")
	}
}

func TestRedactSecrets(t *testing.T) {
	key := "tskey-auth-kABC123-secretValue999"
	line := "failed with AuthKey = customSecret and token " + key
	redacted := redactSecrets(line, []string{key})
	if strings.Contains(redacted, "secretValue999") || strings.Contains(redacted, "customSecret") {
		t.Fatalf("secret leaked in redacted line: %q", redacted)
	}
	if !strings.Contains(redacted, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in %q", redacted)
	}
}

// The Java test snapshotMatchesFixtureLoadedByGoHelper verifies that TailscaleConfigManager writes this fixture.
func TestLoadsJavaGeneratedSnapshot(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("testdata", "java-snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "data", "state")
	quoted, _ := json.Marshal(stateDir)
	path := filepath.Join(dir, ".tsbridge-runtime.json")
	if err := os.WriteFile(path, bytes.Replace(fixture, []byte(`"@STATE_DIR@"`), quoted, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadAndValidateConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	want := &RuntimeConfig{
		Hostname:   "mc-proxy-1",
		StateDir:   stateDir,
		AuthKey:    `tskey-auth-"quoted"\key`,
		ControlURL: "https://headscale.example.com:8443/base",
		Ephemeral:  true,
		Forwards: []TCPForward{
			{BindAddress: "127.0.0.1:25566", Target: "100.64.0.10:25565"},
			{BindAddress: "[::1]:25567", Target: "[fd7a:115c:a1e0::2]:5432"},
			{BindAddress: "127.0.0.2:25566", Target: "db-server.tail1234.ts.net:5432"},
		},
		InboundTCP: []InboundTCP{
			{ListenPort: 19132, Target: "127.0.0.1:19132"},
			{ListenPort: 25565, Target: "[::1]:25565"},
		},
		InboundUDP: []InboundUDP{
			{ListenPort: 19132, Target: "127.0.0.1:19132"},
			{ListenPort: 24454, Target: "[::1]:24455"},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestRuntimeConfigSizeLimit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "snapshot.json")
	raw := []byte(`{"hostname":"mc","stateDir":"` + filepath.ToSlash(filepath.Join(dir, "state")) + `",` +
		`"inboundTcp":[{"listenPort":19132,"target":"127.0.0.1:19132"}]}`)
	for _, tc := range []struct {
		size  int
		valid bool
	}{{maxConfigFileBytes, true}, {maxConfigFileBytes + 1, false}} {
		padded := append(bytes.Clone(raw), bytes.Repeat([]byte(" "), tc.size-len(raw))...)
		if err := os.WriteFile(path, padded, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadAndValidateConfig(path)
		if tc.valid {
			if err != nil {
				t.Fatalf("%d bytes: %v", tc.size, err)
			}
			if len(cfg.InboundTCP) != 1 || cfg.InboundUDP != nil {
				t.Fatalf("unexpected inbound entries: %+v", cfg)
			}
		} else if err == nil || !strings.Contains(err.Error(), "maximum allowed size") {
			t.Fatalf("%d bytes: expected a size error, got %v", tc.size, err)
		}
	}
}
