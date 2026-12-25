package appsock

import (
	"testing"

	"github.com/dlebee/credential-vault/core/winsec"
)

func privateTempDir(t *testing.T) string {
	dir := t.TempDir()
	if err := winsec.MakePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}
