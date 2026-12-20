//go:build darwin

package loginbox

import (
	"reflect"
	"testing"
	"unsafe"

	"github.com/Code-Hex/vz/v3"
)

// machinePointer reads Code-Hex/vz internals. This fails if an upgrade
// moves them, before the window gets a wrong pointer (the window code
// also checks the object's class).
func TestMachinePointerLayout(t *testing.T) {
	f, ok := reflect.TypeOf(vz.VirtualMachine{}).FieldByName("pointer")
	if !ok || f.Type.Kind() != reflect.Pointer {
		t.Fatal("vz.VirtualMachine has no embedded pointer field")
	}
	inner := f.Type.Elem()
	if inner.Kind() != reflect.Struct || inner.NumField() == 0 ||
		inner.Field(0).Type != reflect.TypeOf(unsafe.Pointer(nil)) || inner.Field(0).Offset != 0 {
		t.Fatalf("vz's pointer type changed: %v", inner)
	}
	if machinePointer(&vz.VirtualMachine{}) != nil {
		t.Fatal("a VirtualMachine without an object gave a pointer")
	}
}
