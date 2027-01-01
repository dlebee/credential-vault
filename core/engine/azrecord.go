//go:build !windows

package engine

// azLegacy reads the one switch for the whole Mac that earlier versions had:
// <root>/az-terminal.json, with a MAC like the records of today. settle takes
// it away once it was carried over.
func (e *Engine) azLegacy(vault string) (state int, settle func()) {
	return e.readSealed(vault, azLegacyFile, azLegacyData()), func() { _ = e.removeSealed(azLegacyFile) }
}
