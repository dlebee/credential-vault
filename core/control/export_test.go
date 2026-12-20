package control

// SetTestWriteQueued installs fn, called when a write is about to wait for
// the plugin write lock. Tests use it as a ready signal. Nil clears it.
func SetTestWriteQueued(fn func()) {
	if fn == nil {
		testWriteQueued.Store(nil)
		return
	}
	testWriteQueued.Store(&fn)
}
