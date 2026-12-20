package wire

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"testing"
)

func TestSpliceCounts(t *testing.T) {
	a := &bufEnd{r: bytes.NewReader([]byte("foo"))}
	b := &bufEnd{r: bytes.NewReader([]byte("barbaz"))}
	counts, err := Splice(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if counts != (Counts{AToB: 3, BToA: 6}) {
		t.Fatalf("counts %+v", counts)
	}
	if a.buf.String() != "barbaz" || b.buf.String() != "foo" {
		t.Fatalf("a=%q b=%q", a.buf.Bytes(), b.buf.Bytes())
	}
	if a.closeWrite != 1 || b.closeWrite != 1 {
		t.Fatalf("closewrite a=%d b=%d", a.closeWrite, b.closeWrite)
	}
	if a.full != 0 || b.full != 0 {
		t.Fatalf("full close a=%d b=%d", a.full, b.full)
	}
}

func TestSpliceHalfClose(t *testing.T) {
	endAR, peerAW := io.Pipe()
	peerBR, endBW := io.Pipe()
	endBR, peerBW := io.Pipe()
	peerAR, endAW := io.Pipe()
	endA := &bufEnd{r: endAR, w: endAW}
	endB := &bufEnd{r: endBR, w: endBW}

	type out struct {
		c   Counts
		err error
	}
	done := make(chan out, 1)
	go func() {
		c, err := Splice(endA, endB)
		done <- out{c, err}
	}()

	writeErr := make(chan error, 1)
	go func() {
		_, err := peerAW.Write([]byte("one"))
		peerAW.Close()
		writeErr <- err
	}()
	got, err := io.ReadAll(peerBR)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-writeErr; err != nil {
		t.Fatal(err)
	}
	if string(got) != "one" {
		t.Fatalf("peerB got %q", got)
	}

	gotA := make(chan []byte, 1)
	readErr := make(chan error, 1)
	go func() {
		b, err := io.ReadAll(peerAR)
		gotA <- b
		readErr <- err
	}()
	if _, err := peerBW.Write([]byte("two")); err != nil {
		t.Fatal(err)
	}
	if err := peerBW.Close(); err != nil {
		t.Fatal(err)
	}
	got = <-gotA
	if err := <-readErr; err != nil {
		t.Fatal(err)
	}
	if string(got) != "two" {
		t.Fatalf("peerA got %q", got)
	}

	res := <-done
	if res.err != nil {
		t.Fatal(res.err)
	}
	if res.c != (Counts{AToB: 3, BToA: 3}) {
		t.Fatalf("counts %+v", res.c)
	}
	if endA.closeWrite != 1 || endB.closeWrite != 1 || endA.full != 0 || endB.full != 0 {
		t.Fatalf("closes A write/full %d/%d B %d/%d", endA.closeWrite, endA.full, endB.closeWrite, endB.full)
	}
}

func TestSpliceWriteError(t *testing.T) {
	a := &bufEnd{r: bytes.NewReader([]byte("hello"))}
	fw := &failWriter{}
	b := &bufEnd{r: bytes.NewReader(nil), w: fw}
	counts, err := Splice(a, b)
	if err == nil || !errors.Is(err, errDiskFull) {
		t.Fatalf("err = %v", err)
	}
	if counts.AToB != 0 || counts.BToA != 0 {
		t.Fatalf("counts %+v", counts)
	}
	if !fw.closed {
		t.Fatal("destination was not closed after the write error")
	}
}

func TestSpliceNil(t *testing.T) {
	if _, err := Splice(nil, &bufEnd{}); err == nil {
		t.Fatal("nil a")
	}
	if _, err := Splice(&bufEnd{}, nil); err == nil {
		t.Fatal("nil b")
	}
}

func TestSpliceNetPipe(t *testing.T) {
	aClient, aSrv := testPair(t, "pipe")
	bClient, bSrv := testPair(t, "pipe")
	setSoon(t, aClient, aSrv, bClient, bSrv)

	wantA := bytes.Repeat([]byte("A"), 100_000)
	wantB := bytes.Repeat([]byte("B"), 80_000)
	counts, err := splicePayloads(t, aClient, aSrv, bClient, bSrv, wantA, wantB)
	if err != nil {
		t.Fatal(err)
	}
	if counts != (Counts{AToB: int64(len(wantA)), BToA: int64(len(wantB))}) {
		t.Fatalf("counts %+v", counts)
	}
}

func TestSpliceUnix(t *testing.T) {
	aClient, aSrv := testPair(t, "unix")
	bClient, bSrv := testPair(t, "unix")
	setSoon(t, aClient, aSrv, bClient, bSrv)

	wantA := bytes.Repeat([]byte("a"), 100_000)
	wantB := bytes.Repeat([]byte("b"), 90_000)
	counts, err := splicePayloads(t, aClient, aSrv, bClient, bSrv, wantA, wantB)
	if err != nil {
		t.Fatal(err)
	}
	if counts != (Counts{AToB: int64(len(wantA)), BToA: int64(len(wantB))}) {
		t.Fatalf("counts %+v", counts)
	}
}

func TestSpliceUnixHalfClose(t *testing.T) {
	peerA, connA := unixPair(t)
	peerB, connB := unixPair(t)
	setSoon(t, peerA, connA, peerB, connB)

	type out struct {
		c   Counts
		err error
	}
	done := make(chan out, 1)
	go func() {
		c, err := Splice(connA, connB)
		done <- out{c, err}
	}()

	if _, err := peerA.Write([]byte("one")); err != nil {
		t.Fatal(err)
	}
	closeWrite(t, peerA)
	got, err := io.ReadAll(peerB)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "one" {
		t.Fatalf("peerB got %q before reverse", got)
	}
	if _, err := peerB.Write([]byte("two-more")); err != nil {
		t.Fatal(err)
	}
	closeWrite(t, peerB)
	got, err = io.ReadAll(peerA)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "two-more" {
		t.Fatalf("peerA got %q", got)
	}
	res := <-done
	if res.err != nil {
		t.Fatal(res.err)
	}
	if res.c != (Counts{AToB: 3, BToA: 8}) {
		t.Fatalf("counts %+v", res.c)
	}
}

func splicePayloads(t *testing.T, aClient, aSrv, bClient, bSrv io.ReadWriteCloser, wantA, wantB []byte) (Counts, error) {
	t.Helper()
	type out struct {
		c   Counts
		err error
	}
	done := make(chan out, 1)
	go func() {
		c, err := Splice(aSrv, bSrv)
		done <- out{c, err}
	}()

	_, half := aClient.(interface{ CloseWrite() error })
	var gotA, gotB []byte
	var wg sync.WaitGroup
	errCh := make(chan error, 4)
	wg.Add(4)
	go func() {
		defer wg.Done()
		_, err := io.Copy(aClient, bytes.NewReader(wantA))
		if err != nil {
			errCh <- err
			return
		}
		if half {
			errCh <- closeWriteConn(aClient)
		}
	}()
	go func() {
		defer wg.Done()
		_, err := io.Copy(bClient, bytes.NewReader(wantB))
		if err != nil {
			errCh <- err
			return
		}
		if half {
			errCh <- closeWriteConn(bClient)
		}
	}()
	go func() {
		defer wg.Done()
		if half {
			var err error
			gotB, err = io.ReadAll(bClient)
			errCh <- err
			return
		}
		gotB = make([]byte, len(wantA))
		_, err := io.ReadFull(bClient, gotB)
		errCh <- err
	}()
	go func() {
		defer wg.Done()
		if half {
			var err error
			gotA, err = io.ReadAll(aClient)
			errCh <- err
			return
		}
		gotA = make([]byte, len(wantB))
		_, err := io.ReadFull(aClient, gotA)
		errCh <- err
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(gotB, wantA) || !bytes.Equal(gotA, wantB) {
		t.Fatalf("got %d and %d bytes, want %d and %d", len(gotB), len(gotA), len(wantA), len(wantB))
	}
	if !half {
		// net.Pipe cannot half-close. Both payloads are already copied, so
		// closing the clients unblocks Splice with a clean EOF.
		aClient.Close()
		bClient.Close()
	}
	res := <-done
	return res.c, res.err
}

func closeWriteConn(c io.Closer) error {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

// bufEnd is an in-memory duplex used to watch half-close.
// w, when set, is the write side; otherwise Write goes to buf.
type bufEnd struct {
	r          io.Reader
	w          io.WriteCloser
	buf        bytes.Buffer
	closeWrite int
	full       int
}

func (e *bufEnd) Read(p []byte) (int, error) {
	if e.r == nil {
		return 0, io.EOF
	}
	return e.r.Read(p)
}

func (e *bufEnd) Write(p []byte) (int, error) {
	if e.w != nil {
		return e.w.Write(p)
	}
	return e.buf.Write(p)
}

func (e *bufEnd) CloseWrite() error {
	e.closeWrite++
	if e.w != nil {
		return e.w.Close()
	}
	return nil
}

func (e *bufEnd) Close() error {
	e.full++
	if e.w != nil {
		return e.w.Close()
	}
	return nil
}

var errDiskFull = errors.New("disk full")

type failWriter struct {
	closed bool
}

func (f *failWriter) Write([]byte) (int, error) { return 0, errDiskFull }
func (f *failWriter) Close() error {
	f.closed = true
	return nil
}
