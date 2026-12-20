package main

import (
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	path := os.Getenv("CV_CONTROL_SOCKET")
	if path == "" {
		os.Exit(1)
	}
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		os.Exit(1)
	}
	defer ln.Close()
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, os.Interrupt)
	go func() {
		<-ch
		_ = ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			_, _ = io.Copy(io.Discard, c)
			_ = c.Close()
		}()
	}
}
