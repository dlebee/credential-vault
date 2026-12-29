package egress

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Errors from peeking a TLS ClientHello. They are used as the short
// refusal reason, so the text is stable.
var (
	errNotTLS      = errors.New("stream is not TLS")
	errBadHello    = errors.New("TLS client hello is invalid")
	errNoSNI       = errors.New("TLS client hello has no SNI")
	errEmptySNI    = fmt.Errorf("%w", errNoSNI) // the extension is there, with no name in it
	errSNIMismatch = errors.New("SNI does not match the host")
	errHelloSize   = errors.New("TLS client hello is too large")
	errECH         = errors.New("TLS client hello hides its server name (Encrypted Client Hello)")
)

// extECH is the encrypted_client_hello extension. With it, the name the
// proxy reads is a cover name and the real one is encrypted for whoever
// serves the cover: the rule matched would not be the host reached. A
// hello that carries it is refused, also when the extension is only there
// as padding (GREASE), since the two cannot be told apart.
const extECH = 0xfe0d

// hidesName reports whether a hello extension carries an encrypted server
// name: encrypted_client_hello, the codepoints its drafts used before it
// (0xfe08 to 0xfe0c), or the earlier encrypted_server_name (0xffce). Some
// servers still answer the older ones.
func hidesName(ext int) bool {
	return ext == extECH || (ext >= 0xfe08 && ext <= 0xfe0c) || ext == 0xffce
}

// maxHelloBody is the largest TLS record payload accepted as a ClientHello.
// A TLS record cannot be larger than 2^14 bytes.
const maxHelloBody = 16 << 10

// peekHello reads the first bytes after the CONNECT reply.
//
// If the stream starts with a TLS record, the record is consumed and the
// ClientHello SNI is returned. The record bytes are returned so the caller
// can forward them. If the stream is not TLS, nothing is consumed: a plain
// stream is allowed only when plain is set, and the caller then splices
// from the reader. A short prefix that cannot be TLS is decided as soon
// as it arrives, without waiting for five bytes. The connection deadline
// is set for the peek and cleared before return, so a later splice is
// not bound by it.
//
// When plain is set, a timeout or a short read is not a refusal: the
// caller splices the stream. Serve uses [readPlainClient] for that path
// so upstream bytes can flow while the client is still silent.
func peekHello(br *bufio.Reader, conn net.Conn, host string, plain bool, timeout time.Duration) (record []byte, err error) {
	if timeout > 0 && conn != nil {
		stop := armRead(conn, timeout)
		defer stop()
	}
	hdr, err := peekPrefix(br)
	if err != nil {
		if plain {
			return nil, nil
		}
		if len(hdr) == 0 {
			return nil, err
		}
		if !maybeTLS(hdr) {
			return nil, errNotTLS
		}
		return nil, errNotTLS
	}
	if !looksTLS(hdr) {
		if plain {
			return nil, nil
		}
		return nil, errNotTLS
	}
	return readHelloRecord(br, host)
}

// peekPrefix peeks until the start of the stream is known to be TLS or
// not TLS, or until five bytes have arrived. It does not consume bytes.
func peekPrefix(br *bufio.Reader) ([]byte, error) {
	for n := 1; n <= 5; n++ {
		hdr, err := br.Peek(n)
		if err != nil {
			return hdr, err
		}
		if !maybeTLS(hdr) {
			return hdr, nil
		}
		if n == 5 {
			return hdr, nil
		}
	}
	return nil, io.ErrUnexpectedEOF
}

// readHelloRecord consumes one TLS ClientHello and checks its SNI.
func readHelloRecord(br *bufio.Reader, host string) ([]byte, error) {
	hdr, err := br.Peek(5)
	if err != nil {
		return nil, err
	}
	if hdr[0] != 22 {
		return nil, errBadHello
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	if n <= 0 || n > maxHelloBody {
		return nil, errHelloSize
	}
	rec := make([]byte, 5+n)
	if _, err := io.ReadFull(br, rec); err != nil {
		return nil, err
	}
	if err := checkServerName(rec, host); err != nil {
		return nil, err
	}
	return rec, nil
}

// readPlainClient reads the first client bytes of a stream that may be
// plain. It does not apply a timeout: a server-first protocol can leave
// the client silent. A prefix that is not TLS is returned so the caller
// can forward it. A TLS ClientHello is consumed, checked for SNI, and
// returned as record. Extra bytes that arrived with the hello are
// appended to record so they are forwarded too.
func readPlainClient(br *bufio.Reader, host string) (prefix, record []byte, err error) {
	var buf []byte
	tmp := make([]byte, 512)
	for {
		if len(buf) > 0 && !maybeTLS(buf) {
			return buf, nil, nil
		}
		if len(buf) >= 5 && looksTLS(buf) {
			if buf[0] != 22 {
				return nil, nil, errBadHello
			}
			n := int(binary.BigEndian.Uint16(buf[3:5]))
			if n <= 0 || n > maxHelloBody {
				return nil, nil, errHelloSize
			}
			need := 5 + n
			for len(buf) < need {
				m, rerr := br.Read(tmp)
				if m > 0 {
					buf = append(buf, tmp[:m]...)
				}
				if rerr != nil {
					if len(buf) < need {
						return nil, nil, rerr
					}
					break
				}
			}
			rec := append([]byte(nil), buf[:need]...)
			if perr := checkServerName(rec, host); perr != nil {
				return nil, nil, perr
			}
			if len(buf) > need {
				rec = append(rec, buf[need:]...)
			}
			return nil, rec, nil
		}
		n, rerr := br.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			continue
		}
		if rerr == nil {
			return nil, nil, io.ErrNoProgress
		}
		if len(buf) == 0 {
			return nil, nil, rerr
		}
		if !maybeTLS(buf) {
			return buf, nil, nil
		}
		return nil, nil, errBadHello
	}
}

// maybeTLS reports whether b could still be the start of a TLS record.
// An empty slice is undecided. The first byte must be a TLS content
// type, and a second byte, once present, must be version major 3.
func maybeTLS(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	switch b[0] {
	case 20, 21, 22, 23:
	default:
		return false
	}
	if len(b) == 1 {
		return true
	}
	return b[1] == 3
}

// looksTLS reports whether the first bytes look like a TLS record.
// Content types 20 through 23 with version major 3 are TLS.
func looksTLS(hdr []byte) bool {
	if len(hdr) < 3 {
		return false
	}
	switch hdr[0] {
	case 20, 21, 22, 23:
		return hdr[1] == 3
	default:
		return false
	}
}

// checkServerName checks that a ClientHello is for host, the CONNECT host.
// A client that connects to an IP address sends no server name, so for an
// address the hello must carry none (or the address itself). A hello with an
// empty server_name extension is refused for an address too.
func checkServerName(rec []byte, host string) error {
	sni, err := parseClientHello(rec)
	if _, literal := parseLiteral(host); literal && err == errNoSNI {
		return nil
	}
	if err != nil {
		return err
	}
	if !sniMatch(sni, host) {
		return errSNIMismatch
	}
	return nil
}

// sniMatch compares an SNI name with the CONNECT host. The comparison is
// case-insensitive and ignores one trailing dot on either side.
func sniMatch(sni, host string) bool {
	sni = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(sni)), ".")
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return sni != "" && sni == host
}

// parseClientHello returns the first host_name in the SNI extension.
// rec is one complete TLS record, including the 5-byte header.
func parseClientHello(rec []byte) (string, error) {
	if len(rec) < 5 || rec[0] != 22 {
		return "", errBadHello
	}
	bodyLen := int(binary.BigEndian.Uint16(rec[3:5]))
	if bodyLen+5 != len(rec) {
		return "", errBadHello
	}
	c := cursor{b: rec[5:]}
	typ, ok := c.u8()
	if !ok || typ != 1 {
		return "", errBadHello
	}
	hsLen, ok := c.u24()
	if !ok || hsLen > len(c.b)-c.i {
		return "", errBadHello
	}
	c.b = c.b[:c.i+hsLen]
	// legacy version, random, session id
	if !c.skip(2) || !c.skip(32) {
		return "", errBadHello
	}
	sid, ok := c.u8()
	if !ok || !c.skip(int(sid)) {
		return "", errBadHello
	}
	cs, ok := c.u16()
	if !ok || cs == 0 || cs%2 != 0 || !c.skip(cs) {
		return "", errBadHello
	}
	comp, ok := c.u8()
	if !ok || comp == 0 || !c.skip(int(comp)) {
		return "", errBadHello
	}
	if c.i == len(c.b) {
		return "", errNoSNI
	}
	extLen, ok := c.u16()
	if !ok || extLen != len(c.b)-c.i {
		return "", errBadHello
	}
	var sni string
	for c.i < len(c.b) {
		et, ok := c.u16()
		if !ok {
			return "", errBadHello
		}
		el, ok := c.u16()
		if !ok {
			return "", errBadHello
		}
		data, ok := c.take(el)
		if !ok {
			return "", errBadHello
		}
		if hidesName(et) {
			return "", errECH
		}
		if et != 0 || sni != "" {
			continue
		}
		name, err := parseSNI(data)
		if err != nil {
			return "", err
		}
		sni = name
	}
	if sni == "" {
		return "", errNoSNI
	}
	return sni, nil
}

// parseSNI reads a server_name extension and returns the first host_name.
func parseSNI(data []byte) (string, error) {
	c := cursor{b: data}
	listLen, ok := c.u16()
	if !ok || listLen != len(data)-2 {
		return "", errBadHello
	}
	var name string
	for c.i < len(c.b) {
		typ, ok := c.u8()
		if !ok {
			return "", errBadHello
		}
		n, ok := c.u16()
		if !ok {
			return "", errBadHello
		}
		b, ok := c.take(n)
		if !ok {
			return "", errBadHello
		}
		if typ != 0 || name != "" {
			continue
		}
		if n == 0 || n > 253 {
			return "", errBadHello
		}
		name = string(b)
	}
	if name == "" {
		return "", errEmptySNI
	}
	return name, nil
}

// cursor walks a byte slice without panicking on a short read.
type cursor struct {
	b []byte
	i int
}

func (c *cursor) u8() (byte, bool) {
	if c.i+1 > len(c.b) {
		return 0, false
	}
	v := c.b[c.i]
	c.i++
	return v, true
}

func (c *cursor) u16() (int, bool) {
	if c.i+2 > len(c.b) {
		return 0, false
	}
	v := int(c.b[c.i])<<8 | int(c.b[c.i+1])
	c.i += 2
	return v, true
}

func (c *cursor) u24() (int, bool) {
	if c.i+3 > len(c.b) {
		return 0, false
	}
	v := int(c.b[c.i])<<16 | int(c.b[c.i+1])<<8 | int(c.b[c.i+2])
	c.i += 3
	return v, true
}

func (c *cursor) skip(n int) bool {
	if n < 0 || c.i+n > len(c.b) {
		return false
	}
	c.i += n
	return true
}

func (c *cursor) take(n int) ([]byte, bool) {
	if n < 0 || c.i+n > len(c.b) {
		return nil, false
	}
	v := c.b[c.i : c.i+n]
	c.i += n
	return v, true
}
