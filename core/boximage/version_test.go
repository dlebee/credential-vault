package boximage

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// install fetches version v of the image into f.Dir and returns the disk.
func install(t *testing.T, f *Fetcher, v string) []byte {
	t.Helper()
	src, img := release(t)
	src.tag = "loginbox/v" + v
	f.Source, f.Version = src, v
	if err := f.Fetch(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	return img["disk.img"]
}

func onlyTheImage(t *testing.T, f *Fetcher) {
	t.Helper()
	ents, err := os.ReadDir(filepath.Dir(f.Dir))
	if err != nil || len(ents) != 1 || ents[0].Name() != "loginbox" {
		t.Fatalf("next to the image: %v %v", ents, err)
	}
}

func TestInstalledIsThisVersionOnly(t *testing.T) {
	f := fetcher(t, nil)
	install(t, f, "0.1.0")
	if !f.Installed() {
		t.Fatal("the same version is not installed")
	}
	f.Version = "0.2.0"
	if f.Installed() {
		t.Fatal("another version counts as installed")
	}
	f.Version = "0.1.0"
	if err := os.Remove(filepath.Join(f.Dir, "VERSION")); err != nil {
		t.Fatal(err)
	}
	if f.Installed() {
		t.Fatal("an image with no VERSION counts as installed")
	}
}

// A newer image replaces the old one while a box runs from it. The box
// holds its disk open; that handle still reads the whole old disk after
// the swap, so the swap does not wait for the box to close.
func TestNewVersionReplacesTheOld(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not rename a folder while a file in it is open; the swap fails and the old image stays")
	}
	for _, name := range []string{"other version", "no version"} {
		t.Run(name, func(t *testing.T) {
			f := fetcher(t, nil)
			old := install(t, f, "0.1.0")
			mark := filepath.Join(f.Dir, "only-in-the-old-one")
			if err := os.WriteFile(mark, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if name == "no version" {
				_ = os.Remove(filepath.Join(f.Dir, "VERSION"))
			}
			running, err := os.Open(filepath.Join(f.Dir, "disk.img"))
			if err != nil {
				t.Fatal(err)
			}
			defer running.Close()

			install(t, f, "0.2.0")
			if !f.Installed() {
				t.Fatal("the new version is not installed")
			}
			if _, err := os.Stat(mark); !os.IsNotExist(err) {
				t.Fatalf("the old image is still there: %v", err)
			}
			onlyTheImage(t, f)
			if got, err := io.ReadAll(running); err != nil || !bytes.Equal(got, old) {
				t.Fatalf("the running box lost its disk: %d bytes, %v", len(got), err)
			}
		})
	}
}

func TestFailedFetchKeepsTheOldVersion(t *testing.T) {
	f := fetcher(t, nil)
	old := install(t, f, "0.1.0")
	src, _ := release(t) // serves no 0.2.0
	f.Source, f.Version = src, "0.2.0"
	if err := f.Fetch(context.Background(), nil); err == nil {
		t.Fatal("fetched a version that is not there")
	}
	if f.Installed() {
		t.Fatal("the old version counts as the new one")
	}
	if b, err := os.ReadFile(filepath.Join(f.Dir, "disk.img")); err != nil || !bytes.Equal(b, old) {
		t.Fatalf("the old image is gone: %v", err)
	}
	onlyTheImage(t, f)
}

func TestCleanAfterAnInterruptedFetch(t *testing.T) {
	f := fetcher(t, nil)
	if err := (&Fetcher{Dir: filepath.Join(t.TempDir(), "none", "loginbox")}).Clean(); err != nil {
		t.Fatalf("no folder yet: %v", err)
	}
	install(t, f, "0.1.0")
	parent := filepath.Dir(f.Dir)
	for _, d := range []string{".loginbox-get-123", "loginbox.old"} {
		if err := os.MkdirAll(filepath.Join(parent, d, "ready"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Clean(); err != nil {
		t.Fatal(err)
	}
	onlyTheImage(t, f)
	// Stopped between the swap's two renames: the old image comes back.
	if err := os.Rename(f.Dir, f.Dir+".old"); err != nil {
		t.Fatal(err)
	}
	if err := f.Clean(); err != nil || !f.Installed() {
		t.Fatalf("installed %v: %v", f.Installed(), err)
	}
	onlyTheImage(t, f)
}
