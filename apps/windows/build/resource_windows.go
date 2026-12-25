//go:build windows

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The manifest asks for no more rights than the person has, sharp text on
// every screen, and today's look for buttons and fields.
const manifest = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
<dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/></dependentAssembly></dependency>
<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security></trustInfo>
<compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application><supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/></application></compatibility>
<application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings><dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness><longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware></windowsSettings></application>
</assembly>`

var (
	kernel  = windows.NewLazySystemDLL("kernel32.dll")
	pBegin  = kernel.NewProc("BeginUpdateResourceW")
	pUpdate = kernel.NewProc("UpdateResourceW")
	pEnd    = kernel.NewProc("EndUpdateResourceW")
)

// dress gives a built program its icon, manifest and name, which
// Windows shows when it asks for an administrator and in Task Manager.
func dress(exe, icon, name, version string) error {
	sizes, pngs, err := icons(icon)
	if err != nil {
		return err
	}
	path, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	h, _, e := pBegin.Call(uintptr(unsafe.Pointer(path)), 0)
	if h == 0 {
		return fmt.Errorf("resources of %s: %w", exe, e)
	}
	const rtIcon, rtGroup, rtVersion, rtManifest, english = 3, 14, 16, 24, 0x409
	put := func(kind, id uintptr, b []byte) {
		if ok, _, e := pUpdate.Call(h, kind, id, english, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b))); ok == 0 && err == nil {
			err = fmt.Errorf("resources of %s: %w", exe, e)
		}
	}
	var group bytes.Buffer
	_ = binary.Write(&group, binary.LittleEndian, []uint16{0, 1, uint16(len(sizes))})
	for i, s := range sizes {
		put(rtIcon, uintptr(i+1), pngs[i])
		_ = binary.Write(&group, binary.LittleEndian, struct {
			W, H, Colors, Zero uint8
			Planes, Bits       uint16
			Size               uint32
			ID                 uint16
		}{uint8(s), uint8(s), 0, 0, 1, 32, uint32(len(pngs[i])), uint16(i + 1)})
	}
	put(rtGroup, 3, group.Bytes()) // Wails looks for its window icon at 3
	put(rtManifest, 1, []byte(manifest))
	put(rtVersion, 1, versionInfo(name, version))
	drop := uintptr(0)
	if err != nil {
		drop = 1
	}
	if ok, _, e := pEnd.Call(h, drop); ok == 0 && err == nil {
		err = fmt.Errorf("resources of %s: %w", exe, e)
	}
	return err
}

// versionInfo is a VS_VERSIONINFO: blocks of length, value length, kind, key
// and value, each starting at a multiple of four bytes.
func versionInfo(name, version string) []byte {
	pad := func(b []byte) []byte {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		return b
	}
	text := func(s string) (b []byte) {
		for _, c := range windows.StringToUTF16(s) {
			b = binary.LittleEndian.AppendUint16(b, c)
		}
		return b
	}
	block := func(key string, isText bool, value []byte, inside ...[]byte) []byte {
		n, kind := len(value), uint16(0)
		if isText {
			n, kind = n/2, 1
		}
		b := binary.LittleEndian.AppendUint16([]byte{0, 0}, uint16(n))
		b = pad(append(binary.LittleEndian.AppendUint16(b, kind), text(key)...))
		b = append(b, value...)
		for _, i := range inside {
			b = append(pad(b), i...)
		}
		binary.LittleEndian.PutUint16(b, uint16(len(b)))
		return b
	}
	var v [3]uint16
	_, _ = fmt.Sscanf(version, "%d.%d.%d", &v[0], &v[1], &v[2])
	high, low := uint32(v[0])<<16|uint32(v[1]), uint32(v[2])<<16
	var fixed bytes.Buffer
	_ = binary.Write(&fixed, binary.LittleEndian, []uint32{0xFEEF04BD, 0x10000, high, low, high, low, 0x3F, 0, 0x40004, 1, 0, 0, 0})
	return block("VS_VERSION_INFO", false, fixed.Bytes(),
		block("StringFileInfo", true, nil, block("040904B0", true, nil,
			block("FileDescription", true, text(name)), block("ProductName", true, text("Credential Vault")),
			block("FileVersion", true, text(version)), block("ProductVersion", true, text(version)))),
		block("VarFileInfo", true, nil, block("Translation", false, []byte{0x09, 0x04, 0xB0, 0x04})))
}
