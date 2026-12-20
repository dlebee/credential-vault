// Package loginbox is the macOS throwaway login box: a short-lived
// Virtualization.framework VM with only a browser, shown in its own
// window. It implements core/ports/loginbox.
//
// The image (apps/macos/images/loginbox) is a kernel, an initramfs and a
// read-only disk in Config.Dir. The box gets NAT networking, a screen,
// a keyboard, a pointer and vsock, and nothing of a vault. Its disk stays
// read-only under a RAM overlay, so closing the box erases everything.
//
// The sign-in URL and the device code reach the box on its kernel command
// line, after core/ports/loginbox.Request.Validate. The box's Cancel
// button reaches the Mac on vsock port 7001.
package loginbox
