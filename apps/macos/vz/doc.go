// Package vz is the macOS vault hypervisor. New returns a
// core/ports/vm.Hypervisor backed by Virtualization.framework.
//
//	h := vz.New(vz.Config{Images: imagesDir})
//	m, err := h.Create(ctx, spec)
//	ln, err := m.Listen(vm.EgressPort)
//	err = m.Start(ctx)
//
// The guest has no network device. Host Dial and guest connections to
// Listen travel over virtio-vsock. Start delivers Spec.DiskKey to the
// guest agent as {"op":"unlock","key":"<base64>"} on vsock 1031. The key
// is never placed on the kernel command line.
package vz
