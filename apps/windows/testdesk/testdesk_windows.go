//go:build windows

// Package testdesk is for tests that open windows.
package testdesk

import (
	"os"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

func w16(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }

// Own runs the tests again on a desktop of their own, so their windows
// never take the keyboard from whoever is using this PC.
func Own() {
	const mark = "CV_TEST_DESKTOP"
	if os.Getenv(mark) != "" {
		return
	}
	check := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	name := "cv-test-" + strconv.Itoa(os.Getpid())
	const all = 0x01ff
	if h, _, err := windows.NewLazySystemDLL("user32.dll").NewProc("CreateDesktopW").Call(uintptr(unsafe.Pointer(w16(name))), 0, 0, 0, all, 0); h == 0 {
		panic(err)
	}
	check(os.Setenv(mark, name))
	exe, err := os.Executable()
	check(err)
	si := windows.StartupInfo{Desktop: w16(name), Flags: windows.STARTF_USESTDHANDLES}
	si.Cb = uint32(unsafe.Sizeof(si))
	for f, h := range map[*os.File]*windows.Handle{os.Stdin: &si.StdInput, os.Stdout: &si.StdOutput, os.Stderr: &si.StdErr} {
		*h = windows.Handle(f.Fd())
		_ = windows.SetHandleInformation(*h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT)
	}
	var pi windows.ProcessInformation
	line := windows.ComposeCommandLine(append([]string{exe}, os.Args[1:]...))
	check(windows.CreateProcess(w16(exe), w16(line), nil, nil, true, 0, nil, nil, &si, &pi))
	_, err = windows.WaitForSingleObject(pi.Process, windows.INFINITE)
	check(err)
	var code uint32
	check(windows.GetExitCodeProcess(pi.Process, &code))
	os.Exit(int(code))
}
