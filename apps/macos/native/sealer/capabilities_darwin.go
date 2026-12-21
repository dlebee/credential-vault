//go:build darwin && cgo

package sealer

/*
#include <stdint.h>
void cv_auth_capabilities(int32_t *out);
*/
import "C"

// ReadCapabilities asks the system what this Mac can do. It never prompts.
func ReadCapabilities() Capabilities {
	var out [4]C.int32_t
	C.cv_auth_capabilities(&out[0])
	return Capabilities{
		SecureEnclave:  out[0] == 1,
		Biometry:       Biometry(out[1]),
		BiometricsCode: int32(out[2]),
		OwnerAuthCode:  int32(out[3]),
	}
}
