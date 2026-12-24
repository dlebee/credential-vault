// Package whp runs a vault's VM on the Windows Hypervisor Platform. It is a
// small virtual machine monitor of its own: it boots the vault's Linux kernel
// directly and gives it a console, a disk, entropy and vsock, and nothing
// else. It needs the "Virtual Machine Platform" or "Windows Hypervisor
// Platform" feature and no administrator, on Windows Home too.
//
// The guest's memory and the disk key are in this process. Run it where other
// programs of the user cannot read them: in the app's service.
package whp
