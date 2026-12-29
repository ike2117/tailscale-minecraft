//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadRegularFileNoFollowRejectsReparsePointsAndDevices(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "config.json")
	if err := os.WriteFile(file, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, err := readRegularFileNoFollow(file, 16); err != nil || string(data) != "{}" {
		t.Fatalf("regular file: %q %v", data, err)
	}
	if _, err := readRegularFileNoFollow(file, 1); err == nil {
		t.Fatal("expected the size limit to be enforced")
	}
	for _, path := range []string{dir, "NUL"} {
		if _, err := readRegularFileNoFollow(path, 16); err == nil {
			t.Fatalf("expected %s to be rejected", path)
		}
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(file, link); err != nil {
		t.Skipf("creating symlinks requires a privilege: %v", err)
	}
	if _, err := readRegularFileNoFollow(link, 16); err == nil {
		t.Fatal("expected a symlink to be rejected")
	}
}
