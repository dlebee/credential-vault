package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const tokenUsage = "usage: cv mcp --token-file <path>"

// parseTokenFile reads --token-file from args, the way the released
// Claude Desktop extension starts the helper: mcp --token-file <path>.
func parseTokenFile(args []string) (string, error) {
	file := ""
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--token-file" || a == "-token-file":
			if i+1 >= len(args) {
				return "", errors.New(tokenUsage)
			}
			file = args[i+1]
			i++
		case strings.HasPrefix(a, "--token-file="):
			file = strings.TrimPrefix(a, "--token-file=")
		default:
			return "", fmt.Errorf("unknown argument %q\n%s", a, tokenUsage)
		}
	}
	if file == "" {
		return "", errors.New(tokenUsage)
	}
	return file, nil
}

// readPairingToken reads the pairing code from path. The file must be a
// regular file with mode 0600. The helper reads no other token.
func readPairingToken(path string) (string, error) {
	if path == "" {
		return "", errors.New("token file path is empty")
	}
	path = expandHome(path)
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("can't read the token file: %v (add the pairing again in Credential Vault → Settings → MCP)", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("token file is a symlink")
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("token file is not a regular file")
	}
	if info.Mode().Perm() != 0o600 {
		return "", fmt.Errorf("token file mode is %o, want 0600", info.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("can't read the token file: %v (add the pairing again in Credential Vault → Settings → MCP)", err)
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" {
		return "", errors.New("token file is empty")
	}
	return tok, nil
}

// expandHome turns a leading ~/ into the home directory.
func expandHome(path string) string {
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}
