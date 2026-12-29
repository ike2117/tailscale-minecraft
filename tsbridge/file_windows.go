//go:build windows

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// openPrivateFile opens path without following a reparse point (symlink, junction, ...) at its last component,
// and verifies through the opened handle that it is a regular file on disk. Privacy comes from inherited ACLs.
func openPrivateFile(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, errors.New("runtime config path is invalid")
	}
	handle, err := windows.CreateFile(
		name,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, errors.New("failed to open runtime config file")
	}
	if err := verifyRegularDiskFile(handle); err != nil {
		windows.CloseHandle(handle)
		return nil, err
	}
	return os.NewFile(uintptr(handle), path), nil
}

func verifyRegularDiskFile(handle windows.Handle) error {
	if kind, err := windows.GetFileType(handle); err != nil || kind != windows.FILE_TYPE_DISK {
		return errors.New("runtime config path must be a regular file")
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return errors.New("failed to inspect runtime config file")
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("refusing to open symbolic link or other reparse point for runtime config")
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_DEVICE) != 0 {
		return errors.New("runtime config path must be a regular file")
	}
	return nil
}

// hardLinkCount returns the number of names the file called name inside dir has.
func hardLinkCount(dir *os.Root, name string) (uint64, error) {
	f, err := dir.Open(name)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
		return 0, err
	}
	return uint64(info.NumberOfLinks), nil
}
