//go:build !fakes

// Package internet is a fake internet for integration tests.
// The servers, dialer and tests are built with -tags fakes.
// This file exists so the package is valid when that tag is off, and
// "go test ./..." does not fail the directory for having no Go files.
package internet
