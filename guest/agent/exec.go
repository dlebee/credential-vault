package agent

import (
	"encoding/json"
	"net"
	"strings"
)

const maxCheckOut = 4 << 10

type execReply struct {
	Code   int    `json:"code"`
	Output string `json:"output"`
}

func (a *Agent) serveExec(conn net.Conn, req adminRequest) {
	out, code, err := a.runArgv(req.Argv)
	if err != nil && code == 0 {
		_ = writeResult(conn, err)
		return
	}
	_ = json.NewEncoder(conn).Encode(execReply{Code: code, Output: clipOut(out)})
}

func clipOut(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > maxCheckOut {
		return s[:maxCheckOut]
	}
	return s
}
