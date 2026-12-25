//go:build fakes

// Package internet is a fake internet for integration tests.
//
// It listens on loopback as the real host names plugins dial: GitHub, Microsoft
// Entra, Azure Resource Manager, one AKS API server, DigitalOcean,
// Linode and Cloudflare.
// Each name has a certificate signed by a CA this process generates. Tests
// install that CA and dial with DialContext, so a normal HTTPS client talks to
// the fakes and never leaves the machine.
//
// Every Go file in this package is built only with the "fakes" tag. Release
// builds leave the tag unset and this code is not compiled.
package internet
