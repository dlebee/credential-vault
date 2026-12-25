package loginbox

import (
	"os"
	"path/filepath"
	"strings"

	port "github.com/dlebee/credential-vault/core/ports/loginbox"
)

// Files the image directory holds.
const (
	kernelFile = "Image"
	initrdFile = "initramfs.gz"
	diskFile   = "disk.img"
)

// CancelPort is the vsock port the box's helper reaches: Cancel, and in
// token mode the sealed token.
const CancelPort = 7001

// available reports whether dir holds the image and ready, if set, agrees.
func available(dir string, ready func() bool) bool {
	if dir == "" {
		return false
	}
	for _, f := range []string{kernelFile, initrdFile, diskFile} {
		st, err := os.Stat(filepath.Join(dir, f))
		if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
			return false
		}
	}
	return ready == nil || ready()
}

// consoleArgs start every box's command line. IPv6 is off: the Mac's network
// hands out an IPv6 address a second or two after the browser starts, the
// browser then drops its connections ("network changed"), and a page can stay
// half loaded (Cloudflare's "Loading dashboard"). The Mac's NAT gives IPv4.
const consoleArgs = "console=hvc0 quiet ipv6.disable=1 "

// cmdline is the box's kernel command line. req must be valid: its URL
// and code hold no spaces or quotes.
func cmdline(req port.Request, scale int) string {
	s := consoleArgs + "cvmode=device cvurl=" + req.URL
	if req.Code != "" {
		s += " cvcode=" + req.Code
	}
	return s + scaleArg(scale)
}

// tokenCmdline is a token-mode box's command line. req must be valid; the
// label's spaces travel as underscores (the box turns them back).
func tokenCmdline(req port.TokenRequest, scale int) string {
	return consoleArgs + "cvmode=token cvurl=" + req.URL +
		" cvkey=" + req.Key + " cvlabel=" + strings.ReplaceAll(req.Label, " ", "_") + scaleArg(scale)
}

func scaleArg(scale int) string {
	if scale == 1 {
		return " cvscale=1"
	}
	return ""
}
