// Command standin answers like kubectl for tests. The test builds it under
// that name. It never talks to the real tool.
package main

import (
	"fmt"
	"os"
	"path/filepath"
)

func main() {
	switch name := filepath.Base(os.Args[0]); name {
	case "kubectl":
		fmt.Println(`{"clientVersion":{"gitVersion":"v1.39.2"}}`)
	default:
		fmt.Fprintf(os.Stderr, "standin: unknown name %s\n", name)
		os.Exit(2)
	}
}
