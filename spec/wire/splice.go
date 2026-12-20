package wire

import (
	"errors"
	"fmt"
	"io"
)

// Counts is how many bytes Splice copied, for the audit log.
// The counts are filled in even when Splice also returns an error.
type Counts struct {
	// AToB is bytes read from a and written to b.
	AToB int64
	// BToA is bytes read from b and written to a.
	BToA int64
}

// Splice copies bytes both ways between a and b until each side has finished
// sending. When a read side reaches a clean EOF, Splice half-closes the other
// side's write (CloseWrite) so that peer sees EOF and can still send its own
// remaining bytes. A hard read or write error closes that destination so the
// other direction unblocks.
//
// Splice does not close the read sides. The caller closes a and b after Splice
// returns. Half-close needs CloseWrite, which unix and TCP connections
// implement and net.Pipe does not. A side with no CloseWrite is left open so
// the reverse copy is not cut off; that peer sees EOF only when the caller
// closes the side.
func Splice(a, b io.ReadWriteCloser) (Counts, error) {
	if a == nil || b == nil {
		return Counts{}, errors.New("splice: nil connection")
	}
	type result struct {
		n   int64
		err error
	}
	ab := make(chan result, 1)
	ba := make(chan result, 1)
	go func() {
		n, err := pump(b, a)
		ab <- result{n, err}
	}()
	go func() {
		n, err := pump(a, b)
		ba <- result{n, err}
	}()
	rab := <-ab
	rba := <-ba
	err := errors.Join(rab.err, rba.err)
	if err != nil {
		err = fmt.Errorf("splice: %w", err)
	}
	return Counts{AToB: rab.n, BToA: rba.n}, err
}

// pump copies src to dst. On a clean EOF it half-closes dst. On any other
// error it closes dst so the peer unblocks.
func pump(dst io.WriteCloser, src io.Reader) (int64, error) {
	n, err := io.Copy(dst, src)
	if err != nil {
		cerr := dst.Close()
		if cerr != nil {
			err = errors.Join(err, cerr)
		}
		return n, err
	}
	if cerr := halfClose(dst); cerr != nil {
		return n, cerr
	}
	return n, nil
}

// halfClose shuts down the write side of dst and leaves its read side open.
// Without CloseWrite there is no way to do that, so dst is left open.
func halfClose(dst io.WriteCloser) error {
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := dst.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}
