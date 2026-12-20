//go:build fakes

package main

// extraDoctl returns CV_DOCTL when tests set it. A normal build has no
// such path.
func extraDoctl(getenv func(string) string) string {
	if getenv == nil {
		return ""
	}
	return trimEnv(getenv("CV_DOCTL"))
}
