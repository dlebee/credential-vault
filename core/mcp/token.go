package mcp

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const tokenUsage = "usage: mcp --token-file <path>"

// ReadTokenFile reads a pairing code from path. The file is the one Pair
// wrote, mode 0600. A missing or empty file is an error.
func ReadTokenFile(path string) (string, error) {
	if path == "" {
		return "", errors.New("mcp: token file path is empty")
	}
	if strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("mcp: home directory: %w", err)
		}
		path = filepath.Join(home, path[2:])
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("mcp: can't read the token file: %w", err)
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" {
		return "", errors.New("mcp: token file is empty")
	}
	return tok, nil
}

// ParseTokenFile reads --token-file from args, the way the helper is started.
func ParseTokenFile(args []string) (string, error) {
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
			return "", fmt.Errorf("mcp: unknown argument %q\n%s", a, tokenUsage)
		}
	}
	if file == "" {
		return "", errors.New(tokenUsage)
	}
	return file, nil
}
