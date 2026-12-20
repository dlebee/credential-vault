package vmux

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// Thousands of streams over a pool of four connections: every one gets
// its own echo, and only four connections are ever opened.
func TestPoolCarriesManyStreamsOverFewConnections(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				br := bufio.NewReader(c)
				line, err := br.ReadString('\n')
				if err != nil || strings.TrimSpace(line) != Preface {
					c.Close()
					return
				}
				_ = Serve(struct {
					io.Reader
					io.Writer
					io.Closer
				}{br, c, c}, func(st net.Conn) {
					defer st.Close()
					_, _ = io.Copy(st, st)
				})
			}()
		}
	}()
	p := &Pool{Size: 4, Dial: func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}}
	defer p.Close()

	const n = 3000
	streams := make([]net.Conn, 0, n)
	for i := 0; i < n; i++ {
		st, err := p.Open(context.Background())
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		streams = append(streams, st)
	}
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i, st := range streams {
		wg.Add(1)
		go func(i int, st net.Conn) {
			defer wg.Done()
			msg := fmt.Sprintf("stream %d\n", i)
			if _, err := io.WriteString(st, msg); err != nil {
				errs <- err
				return
			}
			got, err := bufio.NewReader(st).ReadString('\n')
			if err != nil || got != msg {
				errs <- fmt.Errorf("stream %d got %q %v", i, got, err)
			}
		}(i, st)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if got := p.Streams(); got != n {
		t.Fatalf("%d streams open, want %d", got, n)
	}
	if got := accepted.Load(); got != 4 {
		t.Fatalf("%d connections, want 4", got)
	}
	for _, st := range streams {
		st.Close()
	}
}
