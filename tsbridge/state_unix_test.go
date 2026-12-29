//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestSnapshotMustBePrivate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".tsbridge-runtime.json")
	if err := os.WriteFile(path, []byte(`{"hostname":"mc","stateDir":"`+dir+`/state"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0o640, 0o620, 0o610, 0o604, 0o602, 0o601} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := loadAndValidateConfig(path); err == nil || !strings.Contains(err.Error(), "0600") {
			t.Errorf("mode %o: expected rejection, got %v", mode, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "state")); !os.IsNotExist(err) {
		t.Fatalf("a rejected snapshot must not create the state directory: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAndValidateConfig(path); err != nil {
		t.Fatal(err)
	}
}

func TestStateDirIsConfinedToSnapshotDirectory(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "config")
	outside := filepath.Join(base, "outside")
	for _, dir := range []string{root, outside} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "snapshot.json")
	for _, stateDir := range []string{
		"state",
		root,
		outside,
		filepath.Join(outside, "new"),
		root + "/../outside/new",
		root + "-sibling",
		filepath.Join(root, "link"),
		filepath.Join(root, "link", "new"),
	} {
		if err := os.WriteFile(path, []byte(`{"hostname":"mc","stateDir":"`+stateDir+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadAndValidateConfig(path); err == nil {
			t.Errorf("expected stateDir %q to be rejected", stateDir)
		}
	}
	for _, dir := range []string{root, outside} {
		if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o755 {
			t.Errorf("%s was modified: %v %v", dir, info, err)
		}
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Errorf("created %v outside the config directory", entries)
	}
	if entries, _ := os.ReadDir(base); len(entries) != 2 {
		t.Errorf("created a sibling of the config directory: %v", entries)
	}

	nested := filepath.Join(root, "a", "b")
	if err := prepareStateDir(root, nested); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(nested); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("nested state directory not created privately: %v %v", info, err)
	}
}

func TestStateDirEntriesMustNotBeLinksOrSpecialFiles(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "precious")
	if err := os.WriteFile(outside, []byte("untouched"), 0o644); err != nil {
		t.Fatal(err)
	}
	plant := map[string]func(string) error{
		"symlink":          func(p string) error { return os.Symlink(outside, p) },
		"dangling symlink": func(p string) error { return os.Symlink(outside+"-missing", p) },
		"fifo":             func(p string) error { return syscall.Mkfifo(p, 0o600) },
		"directory":        func(p string) error { return os.Mkdir(p, 0o700) },
	}
	for _, name := range append([]string{"tka-profiles"}, tsnetStateFiles...) {
		for kind, create := range plant {
			if name == "tka-profiles" && kind == "directory" {
				continue // tsnet's own subdirectories are fine.
			}
			t.Run(name+" "+kind, func(t *testing.T) {
				root := t.TempDir()
				state := filepath.Join(root, "state")
				if err := os.Mkdir(state, 0o777); err != nil {
					t.Fatal(err)
				}
				if err := create(filepath.Join(state, name)); err != nil {
					t.Fatal(err)
				}
				waitDone(t, "state directory check", func() {
					if err := prepareStateDir(root, state); err == nil || !strings.Contains(err.Error(), name) {
						t.Errorf("expected rejection naming the entry, got %v", err)
					}
				})
				if info, err := os.Stat(state); err != nil || info.Mode().Perm() != 0o700 {
					t.Errorf("state directory must be made private before its contents are checked: %v %v", info, err)
				}
			})
		}
	}
	if data, err := os.ReadFile(outside); err != nil || string(data) != "untouched" {
		t.Fatalf("link target was modified: %q %v", data, err)
	}
	if _, err := os.Lstat(outside + "-missing"); !os.IsNotExist(err) {
		t.Fatalf("dangling link target was created: %v", err)
	}

	root := t.TempDir()
	state := filepath.Join(root, "state")
	if err := os.MkdirAll(filepath.Join(state, "tka-profiles"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range tsnetStateFiles {
		if err := os.WriteFile(filepath.Join(state, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := prepareStateDir(root, state); err != nil {
		t.Fatalf("a normal state directory was rejected: %v", err)
	}
}
