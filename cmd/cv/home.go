package main

import (
	"os"
	"path/filepath"
)

// rootDir is ~/.cv, or $CV_HOME (tests) or $CV_ROOT (the app's own
// setting) when set.
func rootDir() (string, error) {
	if h := os.Getenv("CV_HOME"); h != "" {
		return h, nil
	}
	if h := os.Getenv("CV_ROOT"); h != "" {
		return h, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".cv"), nil
}

func sockPath() (string, error) {
	root, err := rootDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "run", "app.sock"), nil
}

// mcpSockPath is the app socket for a pairing's token file. The app writes
// token files to <root>/mcp/, so the file says which app made it: an MCP
// client started without CV_ROOT still reaches an app that keeps its data
// somewhere other than ~/.cv. An explicit CV_HOME or CV_ROOT wins.
func mcpSockPath(tokenFile string) (string, error) {
	if os.Getenv("CV_HOME") == "" && os.Getenv("CV_ROOT") == "" {
		if abs, err := filepath.Abs(tokenFile); err == nil && filepath.Base(filepath.Dir(abs)) == "mcp" {
			root := filepath.Dir(filepath.Dir(abs))
			sock := filepath.Join(root, "run", "app.sock")
			if info, err := os.Lstat(sock); err == nil && info.Mode()&os.ModeSocket != 0 {
				return sock, nil
			}
		}
	}
	return sockPath()
}
