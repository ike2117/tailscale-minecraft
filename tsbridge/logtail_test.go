//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
)

// productionTags are the build tags of the helpers bundled by build.gradle.kts.
const productionTags = "-tags=ts_omit_logtail"

// TestProductionHelperNeverStoresLoginURL runs the real helper against a control server that demands an interactive
// login. The test binary cannot stand in for it, because tsnet always disables its diagnostic log inside tests.
func TestProductionHelperNeverStoresLoginURL(t *testing.T) {
	gradle, err := os.ReadFile(filepath.Join("..", "build.gradle.kts"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gradle), `"`+productionTags+`"`) {
		t.Fatalf("build.gradle.kts does not build helpers with %s", productionTags)
	}

	dir := t.TempDir()
	helper := filepath.Join(dir, "tsbridge")
	build := exec.Command("go", "build", productionTags, "-buildvcs=false", "-o", helper, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the helper failed: %v\n%s", err, out)
	}

	control := &testcontrol.Server{RequireAuth: true, DERPMap: &tailcfg.DERPMap{}, Logf: func(string, ...any) {}}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.StartTLS()
	defer control.HTTPTestServer.Close()
	ca := filepath.Join(dir, "ca.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: control.HTTPTestServer.Certificate().Raw})
	if err := os.WriteFile(ca, cert, 0o600); err != nil {
		t.Fatal(err)
	}

	// Everything the helper can write ends up in run, including its output.
	run := filepath.Join(dir, "run")
	if err := os.Mkdir(run, 0o700); err != nil {
		t.Fatal(err)
	}
	snapshot, err := json.Marshal(RuntimeConfig{
		Hostname:   "mc",
		StateDir:   filepath.Join(run, "state"),
		ControlURL: control.HTTPTestServer.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(run, "snapshot.json")
	if err := os.WriteFile(config, snapshot, 0o600); err != nil {
		t.Fatal(err)
	}
	output, err := os.Create(filepath.Join(run, "output"))
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()

	cmd := exec.Command(helper, "-config", config, "-exit-on-stdin-close")
	// TS_NO_LOGS_NO_SUPPORT only disables uploads; a helper with a diagnostic log would still write it to disk.
	cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+ca, "TS_NO_LOGS_NO_SUPPORT=true", "HOME="+run, "XDG_CACHE_HOME="+run)
	cmd.Stdout, cmd.Stderr = output, output
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill() }()

	// The helper only prints this message once it has received a login URL.
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		data, err := os.ReadFile(output.Name())
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(loginRequired)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the helper was never asked to log in:\n%s", data)
		}
	}
	stdin.Close()
	expectCleanExit(t, cmd.Wait)

	loginURL := regexp.MustCompile(`/auth/[0-9a-f]+`)
	err = filepath.WalkDir(run, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		if strings.HasPrefix(entry.Name(), "tailscaled.log") {
			t.Errorf("the helper created a diagnostic log file: %s", entry.Name())
		}
		data, err := os.ReadFile(path)
		if loginURL.Match(data) {
			t.Errorf("%s contains a login URL", entry.Name())
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
