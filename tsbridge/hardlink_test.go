package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStateDirFilesMustNotBeHardLinked(t *testing.T) {
	for _, name := range append([]string{"profile-data"}, tsnetStateFiles...) {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			state := filepath.Join(root, "config", "state")
			if err := os.MkdirAll(state, 0o700); err != nil {
				t.Fatal(err)
			}
			outside := filepath.Join(root, "precious")
			if err := os.WriteFile(outside, []byte("untouched"), 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(state, name)
			if err := os.Link(outside, link); err != nil {
				t.Fatal(err)
			}
			err := prepareStateDir(filepath.Dir(state), state)
			if err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "hard links") {
				t.Fatalf("expected a hard link rejection naming the entry, got %v", err)
			}
			if data, err := os.ReadFile(outside); err != nil || string(data) != "untouched" {
				t.Fatalf("link target was modified: %q %v", data, err)
			}

			if err := os.Remove(link); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(link, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := prepareStateDir(filepath.Dir(state), state); err != nil {
				t.Fatalf("a file with a single link was rejected: %v", err)
			}
		})
	}
}
