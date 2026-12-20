package prompt

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func cloneAndWipe(src []byte) []byte {
	out := append([]byte(nil), src...)
	wipe(src)
	return out
}
