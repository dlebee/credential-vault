//go:build windows

package agent

// openNoFollow has no counterpart here: the agent's files are only ever
// installed in the Linux vault.
const openNoFollow = 0
