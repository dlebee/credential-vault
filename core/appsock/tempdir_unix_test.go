//go:build !windows

package appsock

import "testing"

func privateTempDir(t *testing.T) string { return t.TempDir() }
