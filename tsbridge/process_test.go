package main

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const helperEnv = "TSBRIDGE_TEST_RUN_MAIN"

// TestMain lets the test binary stand in for the real helper, so its process lifecycle can be tested.
func TestMain(m *testing.M) {
	if os.Getenv(helperEnv) != "" {
		main()
	}
	os.Exit(m.Run())
}

// startHelper runs the helper with an unreachable control server and waits until tsnet is starting.
func startHelper(t *testing.T) (cmd *exec.Cmd, stdin io.Closer, stdout, stderr io.ReadCloser, log *bufio.Reader) {
	t.Helper()
	dir := t.TempDir()
	snapshot, err := json.Marshal(RuntimeConfig{
		Hostname:   "mc",
		StateDir:   filepath.Join(dir, "state"),
		AuthKey:    "tskey-auth-test",
		ControlURL: "https://127.0.0.1:1",
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "snapshot.json")
	if err := os.WriteFile(path, snapshot, 0o600); err != nil {
		t.Fatal(err)
	}

	cmd = exec.Command(os.Args[0], "-config", path, "-exit-on-stdin-close")
	cmd.Env = append(os.Environ(), helperEnv+"=1", "TS_NO_LOGS_NO_SUPPORT=true")
	if stdin, err = cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if stdout, err = cmd.StdoutPipe(); err != nil {
		t.Fatal(err)
	}
	if stderr, err = cmd.StderrPipe(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	watchdog := time.AfterFunc(30*time.Second, func() { _ = cmd.Process.Kill() })
	defer watchdog.Stop()

	log = bufio.NewReader(stdout)
	for {
		line, err := log.ReadString('\n')
		if err != nil {
			t.Fatalf("helper exited before starting tsnet: %v", err)
		}
		if strings.Contains(line, "tsnet starting with hostname") {
			return cmd, stdin, stdout, stderr, log
		}
	}
}

// expectCleanExit requires wait to report success in less than the 7 seconds TailscaleManager allows before it
// signals the helper. wait also reads any output that is needed, so a hung helper cannot block the test.
func expectCleanExit(t *testing.T, wait func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected exit code 0, got %v", err)
		}
	case <-time.After(6500 * time.Millisecond):
		t.Fatal("helper did not exit after stdin was closed")
	}
}

func TestClosingStdinStopsHelperCleanly(t *testing.T) {
	cmd, stdin, _, stderr, log := startHelper(t)
	go func() { _, _ = io.Copy(io.Discard, stderr) }()
	stdin.Close()
	var rest []byte
	expectCleanExit(t, func() error {
		rest, _ = io.ReadAll(log) // Must finish before Wait, which closes the pipe.
		return cmd.Wait()
	})
	if !strings.Contains(string(rest), "shutdown requested during startup") {
		t.Fatalf("missing shutdown message in %q", rest)
	}
}

// When the JVM is killed, every pipe breaks at once. Writing to them must not kill the helper before cleanup.
func TestHelperSurvivesBrokenOutputPipesDuringShutdown(t *testing.T) {
	cmd, stdin, stdout, stderr, _ := startHelper(t)
	stdout.Close()
	stderr.Close()
	stdin.Close()
	expectCleanExit(t, cmd.Wait)
}
