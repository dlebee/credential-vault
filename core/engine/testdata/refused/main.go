// Command refused is a daemon that answers every call with "method not
// found": a plugin that signs nothing out when it is removed.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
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
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			lines := bufio.NewScanner(c)
			for lines.Scan() {
				var req struct {
					ID json.RawMessage `json:"id"`
				}
				if json.Unmarshal(lines.Bytes(), &req) != nil || len(req.ID) == 0 {
					continue
				}
				fmt.Fprintf(c, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"method not found"}}`+"\n", req.ID)
			}
		}()
	}
}
