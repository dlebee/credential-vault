// Package kvod is the daemon of the two Kevaso plugins, Kevaso and Kevaso
// Admin. It signs in to Kevaso clusters with invite codes, keeps the sign-ins
// on the vault's disk, and answers the tool on the computer (kvo or kvoadm) on
// the tool's channel. Plugin says what the two do differently.
package kvod

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// Plugin is what tells the two plugins apart.
type Plugin struct {
	Tool string // the tool on the computer; its channel has the same name
	Tab  string // the plugin's name in the app
	// Admin is for Kevaso Admin: it takes administrators and nobody else,
	// passes on what kvoadm asks for besides, and has a switch per cluster.
	Admin bool
}

// Main runs the daemon. The vault supervisor starts it with CV_VAULT,
// CV_CONTROL_SOCKET, CV_CHANNEL_<TOOL>_SOCKET, CV_CHANNEL_SECRET_SOCKET and
// CV_DATA_DIR.
func Main(p Plugin) {
	if err := run(p); err != nil {
		fmt.Fprintf(os.Stderr, "kvod: %v\n", err)
		os.Exit(1)
	}
}

func run(p Plugin) error {
	d, err := newDaemon(p, os.Getenv)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	err = d.serve(ctx)
	// A renewed sign-in whose answer is not saved is lost: the old one no
	// longer works.
	d.finish(5 * time.Second)
	return err
}
