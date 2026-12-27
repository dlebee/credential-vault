package supervisor

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// DefaultProxy is unused for daemon identity. Each daemon is given its own
// loopback HTTPS_PROXY port when it starts. The constant remains so older
// callers that named a shared proxy still compile.
const DefaultProxy = "http://127.0.0.1:3128"

// maxSockPath is the most bytes in a unix socket path this package will
// create. Darwin's sun_path is 104 bytes including the terminating NUL, so
// 103 is the longest path that dials on both Darwin and Linux.
const maxSockPath = 103

// channelVar is the environment variable for a channel socket.
// "api" becomes CV_CHANNEL_API_SOCKET. A hyphen becomes an underscore.
func channelVar(name string) string {
	b := []byte(name)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = c - 'a' + 'A'
		case c == '-':
			b[i] = '_'
		}
	}
	return "CV_CHANNEL_" + string(b) + "_SOCKET"
}

// validName reports whether s matches the wire name grammar [a-z0-9-]{1,63}.
func validName(s string) bool {
	if len(s) < 1 || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

func buildEnv(vault, proxy, control, dataDir, home, path string, channels map[string]string) []string {
	env := []string{
		"CV_VAULT=" + vault,
		"CV_CONTROL_SOCKET=" + control,
		"CV_DATA_DIR=" + dataDir,
		"HOME=" + home,
		"HTTPS_PROXY=" + proxy,
	}
	names := make([]string, 0, len(channels))
	for name := range channels {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		env = append(env, channelVar(name)+"="+channels[name])
	}
	if path == "" {
		path = os.Getenv("PATH")
	}
	if path != "" && !strings.ContainsAny(path, "\x00\r\n") {
		env = append(env, "PATH="+path)
	}
	if ca := os.Getenv("SSL_CERT_FILE"); ca != "" && !strings.ContainsAny(ca, "\x00\r\n") {
		env = append(env, "SSL_CERT_FILE="+ca)
	}
	if path := os.Getenv("CV_HELLO_TEST_SECRET_OUT"); path != "" && !strings.ContainsAny(path, "\x00\r\n") {
		env = append(env, "CV_HELLO_TEST_SECRET_OUT="+path)
	}
	return env
}

func (s *Supervisor) daemonDataDir(plugin, daemon string) (string, error) {
	path := filepath.Join(s.dataDir, plugin, daemon)
	if err := os.MkdirAll(path, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(path, 0o700); err != nil {
		return "", err
	}
	return path, nil
}

func (s *Supervisor) allocSock(plugin, daemon, leaf string) (string, error) {
	readable := filepath.Join(s.dir, plugin, daemon, leaf)
	if unixPathOK(readable) {
		if err := os.MkdirAll(filepath.Dir(readable), 0o700); err != nil {
			return "", err
		}
		return readable, nil
	}
	s.sockSeq++
	short := filepath.Join(s.dir, strconv.Itoa(s.sockSeq))
	if !unixPathOK(short) {
		return "", errPathTooLong(s.dir)
	}
	return short, nil
}

func unixPathOK(p string) bool {
	return len(p) > 0 && len(p) <= maxSockPath
}

func errPathTooLong(dir string) error {
	return &pathError{dir: dir}
}

type pathError struct{ dir string }

func (e *pathError) Error() string {
	return "supervisor: socket path too long under " + e.dir
}
