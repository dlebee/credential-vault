// Command kvod is the Kevaso Admin plugin's daemon (guest/kvod): an
// administrator's sign-ins, for kvoadm.
package main

import "github.com/dlebee/credential-vault/guest/kvod"

func main() { kvod.Main(kvod.Plugin{Tool: "kvoadm", Tab: "Kevaso Admin", Admin: true}) }
