package bridge

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBuddySize(t *testing.T) {
	for size, ok := range map[string]bool{"": false, "normal": true, "slim": true, "tiny": false} {
		s := DefaultSettings()
		s.Buddy.Size = size
		if err := validateSettings(s); (err == nil) != ok {
			t.Errorf("size %q: err = %v, want ok %v", size, err, ok)
		}
	}
}

// Settings written before the size existed load with the normal one.
func TestSettingsWithoutBuddySize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	old := `{"general":{"lockOnSleep":true,"maxUnlock":"8h","startAtLogin":true,"appearance":"dark","menuBar":true},` +
		`"buddy":{"show":"open","vaults":"all","keepOpenAdds":"15m","remindBefore":"5m","notify":false},` +
		`"catalog":{"checkUpdates":"daily","installUpdates":"ask","developerFolder":false}}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := (&FileSettings{path: path}).Get()
	if err != nil {
		t.Fatal(err)
	}
	if s.Buddy.Show != "open" || s.Buddy.Size != "normal" {
		t.Fatalf("buddy = %+v", s.Buddy)
	}
}
