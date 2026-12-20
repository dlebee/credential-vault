// Sample for scripts/check-nofakes.sh. Built without the fakes tag.
// The check fails if go tool nm finds core/bridge/wstest here.
package main

import (
	"fmt"
	"os"

	"github.com/dlebee/credential-vault/core/bridge"
)

func main() {
	fmt.Println(bridge.ProtocolID, bridge.MaxMessageBytes)
	os.Exit(0)
}
