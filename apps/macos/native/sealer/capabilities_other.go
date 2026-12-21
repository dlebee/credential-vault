//go:build !(darwin && cgo)

package sealer

// ReadCapabilities reports nothing available off macOS.
func ReadCapabilities() Capabilities { return Capabilities{} }
