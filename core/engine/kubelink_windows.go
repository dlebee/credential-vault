//go:build windows

package engine

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// A normal Windows user cannot make a symlink. ~/.kube/config is instead a
// file the app makes and rewrites whenever its kubeconfig changes. Which
// file is the app's is known by its file id, which a program that edits it in
// place keeps and one that replaces it does not.

// noClusters is what ~/.kube/config holds while no vault shares a cluster.
const noClusters = "apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n"

func (k kubeHookup) marker() string { return filepath.Join(filepath.Dir(k.backup), "link") }

func fileID(f *os.File) (string, error) {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &fi); err != nil {
		return "", err
	}
	if fi.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return "", errors.New("not a plain file")
	}
	return fmt.Sprintf("%08x-%08x%08x", fi.VolumeSerialNumber, fi.FileIndexHigh, fi.FileIndexLow), nil
}

// openOurs opens ~/.kube/config when it is the file the app made.
func (k kubeHookup) openOurs(flag int) (*os.File, error) {
	want, err := os.ReadFile(k.marker())
	if err != nil {
		return nil, err
	}
	var f *os.File
	err = k.home(func() error {
		info, err := os.Lstat(k.path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("not a plain file")
		}
		f, err = os.OpenFile(k.path, flag, 0)
		return err
	})
	if err != nil {
		return nil, err
	}
	if id, err := fileID(f); err != nil || id != strings.TrimSpace(string(want)) {
		f.Close()
		return nil, errors.New("not the app's file")
	}
	return f, nil
}

func (k kubeHookup) linked() bool {
	f, err := k.openOurs(os.O_RDONLY)
	if err != nil {
		return false
	}
	f.Close()
	return true
}

func (k kubeHookup) link() error {
	if err := os.MkdirAll(filepath.Dir(k.marker()), 0o700); err != nil {
		return err
	}
	f, err := k.open(k.path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	id, err := fileID(f)
	if err == nil {
		err = k.fill(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.WriteFile(k.marker(), []byte(id+"\n"), 0o600)
	}
	if err != nil {
		_ = k.home(func() error { return os.Remove(k.path) })
	}
	return err
}

func (k kubeHookup) fill(f *os.File) error {
	body, err := os.ReadFile(k.target)
	if errors.Is(err, os.ErrNotExist) {
		body, err = []byte(noClusters), nil
	}
	if err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if _, err := f.Write(body); err != nil {
		return err
	}
	if err := f.Truncate(int64(len(body))); err != nil {
		return err
	}
	return f.Sync()
}

func (k kubeHookup) unlink() error {
	if !k.linked() {
		return errors.New("~/.kube/config is not the app's file")
	}
	if err := k.home(func() error { return os.Remove(k.path) }); err != nil {
		return err
	}
	return os.Remove(k.marker())
}

// refresh copies the app's kubeconfig into ~/.kube/config while the switch is on.
func (k kubeHookup) refresh() error {
	f, err := k.openOurs(os.O_RDWR)
	if err != nil {
		return nil // off, or no longer the app's file
	}
	err = k.fill(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// otherOwner is always "": ~/.kube/config is a file the app makes here, not
// a link that names its folder.
func (k kubeHookup) otherOwner() string { return "" }

// linkDest is never asked for: there is no other copy to take over from.
func (k kubeHookup) linkDest() (string, error) { return "", errors.New("not a link") }

// toTarget has nothing to do: refresh copies from the app's file.
func (k kubeHookup) toTarget() error { return nil }
