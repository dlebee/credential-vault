package releases

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/testlink"
)

func sumOf(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func TestVerifyFiles(t *testing.T) {
	t.Parallel()
	yamlBody := []byte("name: hello\n")
	wasm := []byte("wasm-bytes")
	good := map[string][]byte{"cvplugin.yaml": yamlBody, "plugin.wasm": wasm}
	tests := []struct {
		name    string
		sums    string
		files   map[string][]byte
		want    error
		notWant error
		extra   string
	}{
		{name: "match", sums: sumsDoc(good), files: good},
		{name: "crlf and prefix and upper", sums: crlfSums(good), files: good},
		{name: "binary mode", sums: sumOf(wasm) + " *plugin.wasm\n", files: map[string][]byte{"plugin.wasm": wasm}},
		{name: "comment", sums: "# note\n\n" + sumsDoc(good), files: good},
		{
			name:  "mismatch",
			sums:  strings.Repeat("ab", 32) + "  plugin.wasm\n",
			files: map[string][]byte{"plugin.wasm": wasm},
			want:  ErrChecksum,
		},
		{
			name:  "placeholder token",
			sums:  PlaceholderDigest + "  plugin.wasm\n",
			files: map[string][]byte{"plugin.wasm": wasm},
			want:  ErrPlaceholder,
		},
		{
			name:    "three ascii dots",
			sums:    "sha256:...  plugin.wasm\n",
			files:   map[string][]byte{"plugin.wasm": wasm},
			notWant: ErrPlaceholder,
			extra:   "64 hex",
		},
		{
			name:  "placeholder in manifest",
			sums:  line(yamlWith(PlaceholderDigest), "cvplugin.yaml"),
			files: map[string][]byte{"cvplugin.yaml": yamlWith(PlaceholderDigest)},
			want:  ErrPlaceholder,
		},
		{
			name:  "ascii dots in manifest body",
			sums:  line(yamlWith("sha256:..."), "cvplugin.yaml"),
			files: map[string][]byte{"cvplugin.yaml": yamlWith("sha256:...")},
		},
		{
			name:  "extra",
			sums:  line(wasm, "plugin.wasm"),
			files: map[string][]byte{"plugin.wasm": wasm, "notes.txt": []byte("x")},
			want:  ErrExtra,
		},
		{
			name:  "missing",
			sums:  line(wasm, "plugin.wasm") + line(yamlBody, "cvplugin.yaml"),
			files: map[string][]byte{"plugin.wasm": wasm},
			want:  ErrMissing,
		},
		{name: "empty", sums: "", want: ErrNotFound, extra: "lists no files"},
		{
			name:  "lists itself",
			sums:  strings.Repeat("ab", 32) + "  " + SumsName + "\n",
			extra: "must not list itself",
		},
		{
			name:  "duplicate",
			sums:  line(wasm, "plugin.wasm") + line(wasm, "plugin.wasm"),
			extra: "duplicate",
		},
		{
			name:  "slash",
			sums:  line(wasm, "dir/plugin.wasm"),
			extra: "invalid",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := VerifyFiles([]byte(tt.sums), tt.files)
			if tt.extra == "lists no files" || tt.name == "empty" {
				if err == nil || !strings.Contains(err.Error(), "lists no files") {
					t.Fatalf("got %v", err)
				}
				return
			}
			if tt.want == nil && tt.extra == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("got %v", err)
			}
			if tt.notWant != nil && errors.Is(err, tt.notWant) {
				t.Fatalf("got %v", err)
			}
			if tt.extra != "" && (err == nil || !strings.Contains(err.Error(), tt.extra)) {
				t.Fatalf("got %v", err)
			}
			if tt.want == nil && tt.extra != "" && err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestVerifyDir(t *testing.T) {
	t.Parallel()
	wasm := []byte("wasm-bytes")
	files := map[string][]byte{"plugin.wasm": wasm, "cvplugin.yaml": []byte("ok\n")}
	dir := writeTree(t, files)
	if err := VerifyDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyDir(dir); !errors.Is(err, ErrExtra) {
		t.Fatalf("extra: %v", err)
	}

	linked := writeTree(t, files)
	testlink.Make(t, filepath.Join(linked, "plugin.wasm"), filepath.Join(linked, "link.wasm"))
	if err := VerifyDir(linked); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink: %v", err)
	}

	nested := writeTree(t, files)
	if err := os.Mkdir(filepath.Join(nested, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := VerifyDir(nested); err == nil || !strings.Contains(err.Error(), "sub") {
		t.Fatalf("dir: %v", err)
	}

	if err := VerifyDir(t.TempDir()); !errors.Is(err, ErrMissing) {
		t.Fatalf("no sums: %v", err)
	}
	hidden := writeTree(t, files)
	if err := os.WriteFile(filepath.Join(hidden, ".DS_Store"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyDir(hidden); err == nil || !strings.Contains(err.Error(), ".DS_Store") {
		t.Fatalf("hidden: %v", err)
	}
}

func TestVerifyTooLargeSums(t *testing.T) {
	t.Parallel()
	sums := bytes.Repeat([]byte("a"), int(maxSumsBytes)+1)
	err := VerifyFiles(sums, nil)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("got %v", err)
	}
}

func sumsDoc(files map[string][]byte) string {
	var b strings.Builder
	for _, name := range []string{"cvplugin.yaml", "plugin.wasm"} {
		if body, ok := files[name]; ok {
			fmt.Fprintf(&b, "%s  %s\n", sumOf(body), name)
		}
	}
	return b.String()
}

func crlfSums(files map[string][]byte) string {
	var b strings.Builder
	for _, name := range []string{"cvplugin.yaml", "plugin.wasm"} {
		body := files[name]
		fmt.Fprintf(&b, "sha256:%s  %s\r\n", strings.ToUpper(sumOf(body)), name)
	}
	return b.String()
}

func line(body []byte, name string) string {
	return sumOf(body) + "  " + name + "\n"
}

func yamlWith(digest string) []byte {
	return []byte("assets:\n  plugin.wasm: \"" + digest + "\"\n")
}

func writeTree(t *testing.T, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	var sums strings.Builder
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	// Stable checksum order is not required. Write every file, then the sums.
	for _, name := range names {
		body := files[name]
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&sums, "%s  %s\n", sumOf(body), name)
	}
	if err := os.WriteFile(filepath.Join(dir, SumsName), []byte(sums.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}
