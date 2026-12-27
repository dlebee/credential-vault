package main

const (
	// initPath is PATH for init itself: the initramfs's own folders only.
	// The data disk is mounted on /root, and nothing on it may decide which
	// program init starts. (Init's helpers are started by full path too.)
	initPath = "/usr/sbin:/usr/bin:/sbin:/bin"
	// daemonPath is PATH for the daemons, which run in the assembled tool
	// root and look for the vault's tools first.
	daemonPath = "/root/.cv/tools:" + initPath
)
