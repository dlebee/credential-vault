package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
)

const (
	agentFailure           = 5
	agentSuccess           = 6
	agentRequestIdentities = 11
	agentIdentitiesAnswer  = 12
	agentSignRequest       = 13
	agentSignResponse      = 14
	maxAgentMsg            = 256 << 10
)

func serveSSH(conn net.Conn, keys *keyStore) {
	defer conn.Close()
	for {
		msg, err := readAgentMsg(conn)
		if err != nil {
			return
		}
		reply := handleAgent(msg, keys)
		if err := writeAgentMsg(conn, reply); err != nil {
			return
		}
	}
}

func handleAgent(msg []byte, keys *keyStore) []byte {
	if len(msg) == 0 {
		return []byte{agentFailure}
	}
	switch msg[0] {
	case agentRequestIdentities:
		ids := keys.identities()
		out := []byte{agentIdentitiesAnswer}
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(ids)))
		out = append(out, n[:]...)
		for _, k := range ids {
			blob, err := publicBlob(k)
			if err != nil {
				continue
			}
			out = appendBytes(out, blob)
			out = appendString(out, k.Comment)
		}
		return out
	case agentSignRequest:
		rest := msg[1:]
		blob, rest, ok := parseBytes(rest)
		if !ok {
			return []byte{agentFailure}
		}
		data, rest, ok := parseBytes(rest)
		if !ok {
			return []byte{agentFailure}
		}
		priv, ok := keys.privateFor(blob)
		if !ok {
			return []byte{agentFailure}
		}
		sig := ed25519Sign(priv, data)
		sigBlob := appendString(nil, "ssh-ed25519")
		sigBlob = appendBytes(sigBlob, sig)
		out := []byte{agentSignResponse}
		return appendBytes(out, sigBlob)
	default:
		return []byte{agentFailure}
	}
}

func publicBlob(k Key) ([]byte, error) {
	fields := splitFields(k.Public)
	if len(fields) < 2 {
		return nil, fmt.Errorf("bad public key")
	}
	return decodeB64(fields[1])
}

func readAgentMsg(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxAgentMsg {
		return nil, fmt.Errorf("agent message length %d", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body, nil
}

func writeAgentMsg(w io.Writer, body []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(body)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}
