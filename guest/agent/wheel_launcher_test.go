package agent

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTinyWheel(t *testing.T, dir string) {
	t.Helper()
	f, err := os.Create(filepath.Join(dir, "pkg.whl"))
	if err != nil {
		t.Fatal(err)
	}
	z := zip.NewWriter(f)
	w, err := z.Create("tinycli/__init__.py")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("# tiny\n"))
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// A wheel tool runs "python3.12 -m entry" unless its manifest launcher
// says otherwise; a launcher keeps the wheels on PYTHONPATH and adds its
// own env lines and command (linode-cli --suppress-warnings).
func TestWheelLauncher(t *testing.T) {
	cases := []struct {
		name string
		l    *toolLauncher
		want []string
	}{
		{"default", nil, []string{"exec python3.12 -m tinycli\n"}},
		{"launcher", &toolLauncher{Env: []string{"A=1"}, Exec: []string{"python3.12", "-m", "tinycli", "--suppress-warnings"}}, []string{"env A=1\n", "exec python3.12 -m tinycli --suppress-warnings\n"}},
		{"empty exec keeps the default", &toolLauncher{Env: []string{"A=1"}}, []string{"exec python3.12 -m tinycli\n"}},
	}
	for _, c := range cases {
		dir := t.TempDir()
		wheels := filepath.Join(dir, "tool.wheels")
		if err := os.MkdirAll(wheels, 0o700); err != nil {
			t.Fatal(err)
		}
		writeTinyWheel(t, wheels)
		dst := filepath.Join(dir, "tool")
		if err := finishWheel(dst, wheels, "tinycli", c.l); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		raw, err := os.ReadFile(dst)
		if err != nil {
			t.Fatal(err)
		}
		s := string(raw)
		if !strings.HasPrefix(s, "#!/run/cv/cvexec\nenv PYTHONPATH="+dst+".site\n") {
			t.Fatalf("%s: launcher %q", c.name, s)
		}
		for _, w := range c.want {
			if !strings.Contains(s, w) {
				t.Fatalf("%s: launcher %q lacks %q", c.name, s, w)
			}
		}
		if _, err := os.Stat(filepath.Join(dst+".site", "tinycli", "__init__.py")); err != nil {
			t.Fatalf("%s: wheel not unpacked: %v", c.name, err)
		}
	}
}
