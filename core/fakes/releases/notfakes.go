//go:build !fakes

// Package releases is a fake GitHub releases API.
// The server and its tests are built with -tags fakes.
// This file exists so the package is valid when that tag is off.
package releases
