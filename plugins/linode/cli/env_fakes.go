//go:build fakes

package main

import "strings"

// standinEnv copies the stand-in variables into the linode-cli environment.
func standinEnv(getenv func(string) string) []string {
	var env []string
	for _, key := range []string{"CV_LINODE_STANDIN_NET", "CV_LINODE_STANDIN_TOKEN"} {
		if v := strings.TrimSpace(getenv(key)); v != "" && !strings.ContainsAny(v, "\x00\r\n") {
			env = append(env, key+"="+v)
		}
	}
	return env
}
