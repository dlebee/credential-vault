//go:build !linux

package agent

func (a *Agent) rebuildRoot() error { return nil }

func currentRoot() string { return "" }

// CurrentRoot is always empty off Linux.
func CurrentRoot() string { return "" }
