package main

// LoginItem registers or unregisters the app as a login item.
// The native implementation is SMAppService.mainApp.
type LoginItem interface {
	SetEnabled(on bool) error
}

// SyncStartAtLogin applies general.startAtLogin. Errors are returned
// for the caller to log; they are never fatal.
func SyncStartAtLogin(item LoginItem, want bool) error {
	if item == nil {
		return nil
	}
	return item.SetEnabled(want)
}
