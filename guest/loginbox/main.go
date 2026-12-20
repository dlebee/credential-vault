// Command cvsend runs inside the throwaway login box (apps/macos/images/
// loginbox). The sign-in bar extension reaches it on 127.0.0.1 with a
// per-boot secret only the extension can read.
//
// /cancel tells the Mac to close the box. /send takes a token the user
// pasted, seals it to the vault's X25519 public key and sends only the
// sealed bytes to the Mac over vsock; the Mac relays them to the vault,
// which alone can open them. Without a vault key (a device-code box)
// /send is refused.
//go:build linux

package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/dlebee/credential-vault/spec/sealbox"
	"golang.org/x/sys/unix"
)

// sendVsock writes one sealed line to the Mac (CID 2) and reads one reply.
func sendVsock(port uint32, msg sealbox.Sealed) error {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("vsock: %w", err)
	}
	f := os.NewFile(uintptr(fd), "vsock")
	defer f.Close()
	if err := unix.Connect(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_HOST, Port: port}); err != nil {
		return fmt.Errorf("vsock connect: %w", err)
	}
	line, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	reply := make([]byte, 256)
	n, _ := f.Read(reply)
	if !bytes.HasPrefix(reply[:n], []byte("ok")) {
		return fmt.Errorf("vault: %s", bytes.TrimSpace(reply[:n]))
	}
	return nil
}

func main() {
	var vaultPub []byte
	if k := os.Getenv("CV_VAULT_KEY"); k != "" {
		b, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(b) != 32 {
			fmt.Fprintln(os.Stderr, "cvsend: CV_VAULT_KEY must be a base64 X25519 public key")
			os.Exit(2)
		}
		vaultPub = b
	}
	secret := os.Getenv("CV_SEND_SECRET")
	label := os.Getenv("CV_LABEL")
	if len(secret) < 32 {
		fmt.Fprintln(os.Stderr, "cvsend: CV_SEND_SECRET is missing")
		os.Exit(2)
	}
	http.HandleFunc("/send", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CV-Secret")), []byte(secret)) != 1 {
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		if vaultPub == nil {
			http.Error(w, "this box does not take tokens", http.StatusForbidden)
			return
		}
		var body struct {
			Token string `json:"token"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&body); err != nil || body.Token == "" {
			http.Error(w, "no token", http.StatusBadRequest)
			return
		}
		tok := []byte(body.Token)
		body.Token = ""
		msg, err := sealbox.Seal(vaultPub, label, tok)
		for i := range tok {
			tok[i] = 0
		}
		if err == nil {
			err = sendVsock(7001, msg)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		fmt.Fprintln(w, "sent")
	})
	// Cancel: tell the Mac to destroy the box (and the vault to stop
	// waiting), like closing the window.
	http.HandleFunc("/cancel", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CV-Secret")), []byte(secret)) != 1 {
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		if err := sendVsock(7001, sealbox.Sealed{V: 1, Label: label, Cancel: true}); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		fmt.Fprintln(w, "cancelled")
	})
	srv := &http.Server{Addr: "127.0.0.1:7777", ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second}
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "cvsend:", err)
		os.Exit(1)
	}
}
