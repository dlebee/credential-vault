// Command kvod is the Kevaso plugin's daemon (guest/kvod): plain users'
// sign-ins, for kvo.
package main

import "github.com/dlebee/credential-vault/guest/kvod"

func main() { kvod.Main(kvod.Plugin{Tool: "kvo", Tab: "Kevaso"}) }
