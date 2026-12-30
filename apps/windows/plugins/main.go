// plugins builds the official plugins for a development version of the app:
//
//	go run ./apps/windows/plugins [-out folder] [id...]
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/dlebee/credential-vault/apps/windows/plugins/pack"
)

func main() {
	out := flag.String("out", "apps/windows/dist/dev-plugins", "where the folders go")
	flag.Parse()
	ids := flag.Args()
	if len(ids) == 0 {
		ids = []string{"azure-cli", "digitalocean", "git", "github-cli", "kubernetes", "linode", "wrangler", "ssh", "kevaso", "kevaso-admin"}
	}
	errs := make([]error, len(ids))
	slots := make(chan struct{}, 3)
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			errs[i] = pack.Build(filepath.Join("plugins", id), filepath.Join(*out, id))
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
