//go:build !windows

package main

import (
	"errors"
	"os"
	"syscall"
)

// openPrivateFile opens path with O_NOFOLLOW so a symlink cannot be traversed or swapped in, and verifies
// through the opened descriptor that it is a regular file only its owner can access.
// O_NONBLOCK keeps a FIFO at path from blocking the open before the regular-file check.
func openPrivateFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, errors.New("refusing to open symbolic link for runtime config")
		}
		return nil, errors.New("failed to open runtime config file")
	}
	info, err := f.Stat()
	switch {
	case err != nil:
		err = errors.New("failed to stat runtime config file")
	case !info.Mode().IsRegular():
		err = errors.New("runtime config path must be a regular file")
	case info.Mode().Perm()&0o077 != 0:
		err = errors.New("runtime config file must not be accessible by group or others (expected mode 0600)")
	default:
		return f, nil
	}
	f.Close()
	return nil, err
}

// hardLinkCount returns the number of names the file called name inside dir has.
func hardLinkCount(dir *os.Root, name string) (uint64, error) {
	info, err := dir.Lstat(name)
	if err != nil {
		return 0, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("link count is unavailable")
	}
	return uint64(stat.Nlink), nil
}
