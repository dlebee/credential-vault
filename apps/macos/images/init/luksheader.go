package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// The LUKS2 header is not authenticated: whoever can write the disk image
// on the host can write any header. A header that names another cipher, or
// that keeps its key in the clear, would open with any key and store what
// the vault writes in a form the host can read. So the header is never
// handed to cryptsetup as found. It is read once into memory, both copies
// are judged here, the metadata must be exactly what a vault's own format
// makes, and cryptsetup then opens the disk from a copy of those checked
// bytes (a detached header), not from the disk.

// readyLabel is written to the LUKS2 header's label once a first format
// has finished: luksFormat, open, mkfs and sync all succeeded.
const readyLabel = "cv-ready"

const (
	// maxIterations bounds a key stretch a header may ask for. A disk
	// formatted before the count was fixed carries what two seconds of a
	// fast machine came to.
	maxIterations  = 200_000_000
	luksBinSize    = 4096
	luksMaxDataOff = 64 << 20
	vaultCipher    = "aes-xts-plain64"
	// maxKeyArea bounds the keyslot's stored key, which init reads into
	// memory. A vault's is 258048 bytes (a 512-bit key in 4000 stripes),
	// or half that for a 256-bit key.
	maxKeyArea = 1 << 20
	// maxArgonKiB bounds the memory an argon2 key stretch may ask for,
	// whatever the vault's size. See argonLimitKiB for the other bound.
	maxArgonKiB = 1 << 20
)

// guestMemKiB reports the vault's memory in KiB, or 0 when it cannot be
// read. A variable for the tests.
var guestMemKiB = func() uint64 {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	return memTotalKiB(raw)
}

// memTotalKiB reads the MemTotal line of /proc/meminfo.
func memTotalKiB(meminfo []byte) uint64 {
	for _, line := range strings.Split(string(meminfo), "\n") {
		rest, ok := strings.CutPrefix(line, "MemTotal:")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			return 0
		}
		n, err := strconv.ParseUint(f[0], 10, 64)
		if err != nil {
			return 0
		}
		return n
	}
	return 0
}

// argonLimitKiB is the most memory a header's argon2 key stretch may
// name in a vault with memKiB of memory: three quarters of it, and never
// more than maxArgonKiB. The stretch runs in cryptsetup, which the
// kernel ends when the memory runs out; the bound keeps a header from
// taking the vault down with it. The earlier app let cryptsetup choose,
// which is at most half the memory of the vault that formatted the disk
// and at most 1 GiB, so a disk it made opens in a vault of the same size.
func argonLimitKiB(memKiB uint64) uint64 {
	if memKiB == 0 {
		return maxArgonKiB
	}
	return min(memKiB/4*3, maxArgonKiB)
}

var (
	luksMagic1 = []byte{'L', 'U', 'K', 'S', 0xba, 0xbe}
	luksMagic2 = []byte{'S', 'K', 'U', 'L', 0xba, 0xbe}
	// luksHdrSizes are the sizes a LUKS2 header (binary part and JSON) may
	// have. The second copy follows the first.
	luksHdrSizes = []uint64{16 << 10, 32 << 10, 64 << 10, 128 << 10, 256 << 10, 512 << 10, 1 << 20, 2 << 20, 4 << 20}
)

// errNoHeader means the disk does not start with a usable LUKS2 header.
var errNoHeader = errors.New("no LUKS2 header")

// luksCopy is one of the two header copies, with a checksum that holds.
type luksCopy struct {
	bin   [luksBinSize]byte
	json  []byte // the JSON area as stored: hdrSize-4096 bytes
	size  uint64
	seqid uint64
}

func (c *luksCopy) label() string {
	l := c.bin[24:72]
	if i := bytes.IndexByte(l, 0); i >= 0 {
		l = l[:i]
	}
	return string(l)
}

// readCopy reads the header copy at off. second says which magic to expect.
func readCopy(r io.ReaderAt, off uint64, second bool) (*luksCopy, error) {
	c := &luksCopy{}
	if _, err := r.ReadAt(c.bin[:], int64(off)); err != nil {
		return nil, errNoHeader
	}
	magic := luksMagic1
	if second {
		magic = luksMagic2
	}
	if !bytes.Equal(c.bin[:6], magic) {
		return nil, errNoHeader
	}
	if v := binary.BigEndian.Uint16(c.bin[6:8]); v != 2 {
		return nil, fmt.Errorf("LUKS version %d", v)
	}
	c.size = binary.BigEndian.Uint64(c.bin[8:16])
	c.seqid = binary.BigEndian.Uint64(c.bin[16:24])
	okSize := false
	for _, s := range luksHdrSizes {
		okSize = okSize || s == c.size
	}
	if !okSize {
		return nil, fmt.Errorf("header size %d", c.size)
	}
	if binary.BigEndian.Uint64(c.bin[256:264]) != off {
		return nil, errors.New("header is not where it says it is")
	}
	alg := c.bin[72:104]
	if i := bytes.IndexByte(alg, 0); i >= 0 {
		alg = alg[:i]
	}
	if string(alg) != "sha256" {
		return nil, fmt.Errorf("header checksum %q", alg)
	}
	c.json = make([]byte, c.size-luksBinSize)
	if _, err := r.ReadAt(c.json, int64(off)+luksBinSize); err != nil {
		return nil, errors.New("header is cut short")
	}
	want := c.checksum()
	if !bytes.Equal(c.bin[448:448+sha256.Size], want[:]) {
		return nil, errors.New("header checksum does not match")
	}
	return c, nil
}

func (c *luksCopy) checksum() [sha256.Size]byte {
	h := sha256.New()
	bin := c.bin
	clear(bin[448:512])
	h.Write(bin[:])
	h.Write(c.json)
	return [sha256.Size]byte(h.Sum(nil))
}

// pickCopy chooses between the two copies the way cryptsetup does: the
// one with the higher sequence number, the first on a tie, or the only one
// whose checksum holds. A disk with neither is errNoHeader.
func pickCopy(r io.ReaderAt) (*luksCopy, error) {
	first, err1 := readCopy(r, 0, false)
	var second *luksCopy
	var err2 error = errNoHeader
	if first != nil {
		second, err2 = readCopy(r, first.size, true)
	} else {
		for _, off := range luksHdrSizes {
			if second, err2 = readCopy(r, off, true); second != nil {
				break
			}
		}
	}
	switch {
	case first != nil && second != nil:
		if second.seqid > first.seqid {
			return second, nil
		}
		return first, nil
	case first != nil:
		return first, nil
	case second != nil:
		return second, nil
	}
	if !errors.Is(err1, errNoHeader) {
		return nil, err1
	}
	return nil, err2
}

// luksLayout is what a checked header says about the disk.
type luksLayout struct {
	keyBytes   int    // the volume key's size
	sectorSize uint64 // of the encrypted data
	dataOffset uint64 // where the data starts, in bytes
	areaOffset uint64 // the keyslot's stored key
	areaSize   uint64
}

// checkMeta judges the JSON area of a header copy. Only the metadata a
// vault's own format writes passes: one luks2 keyslot whose stored key is
// encrypted with aes-xts-plain64, one aes-xts-plain64 data segment, one
// digest joining them, no tokens, no flags or requirements. Every object
// may hold only the fields named here, and a field given twice is refused,
// so nothing cryptsetup reads goes unjudged.
func checkMeta(area []byte, hdrSize uint64) (luksLayout, error) {
	var lay luksLayout
	// The text ends at the first zero byte, for cryptsetup too.
	if i := bytes.IndexByte(area, 0); i >= 0 {
		area = area[:i]
	}
	top, err := strictObject(area)
	if err != nil {
		return lay, err
	}
	if err := onlyKeys("metadata", top, "keyslots", "tokens", "segments", "digests", "config"); err != nil {
		return lay, err
	}
	if tok, ok := top["tokens"]; ok {
		if m, isObj := tok.(map[string]any); !isObj || len(m) != 0 {
			return lay, errors.New("the header has tokens")
		}
	}

	slots, err := object(top, "keyslots")
	if err != nil {
		return lay, err
	}
	if len(slots) != 1 {
		return lay, fmt.Errorf("the header has %d keyslots, not one", len(slots))
	}
	var slotID string
	for id := range slots {
		slotID = id
	}
	if _, err := strconv.ParseUint(slotID, 10, 8); err != nil {
		return lay, fmt.Errorf("keyslot name %q", slotID)
	}
	slot, err := object(slots, slotID)
	if err != nil {
		return lay, err
	}
	if err := onlyKeys("keyslot", slot, "type", "key_size", "af", "area", "kdf", "priority"); err != nil {
		return lay, err
	}
	if err := wantString("keyslot type", slot, "type", "luks2"); err != nil {
		return lay, err
	}
	if lay.keyBytes, err = keySize(slot); err != nil {
		return lay, fmt.Errorf("keyslot: %w", err)
	}
	if p, ok := slot["priority"]; ok {
		if n, err := integer(p); err != nil || n > 2 {
			return lay, errors.New("keyslot priority")
		}
	}
	af, err := object(slot, "af")
	if err != nil {
		return lay, err
	}
	if err := onlyKeys("keyslot af", af, "type", "stripes", "hash"); err != nil {
		return lay, err
	}
	if err := wantString("keyslot af type", af, "type", "luks1"); err != nil {
		return lay, err
	}
	if err := wantString("keyslot af hash", af, "hash", "sha256", "sha512"); err != nil {
		return lay, err
	}
	if n, err := integer(af["stripes"]); err != nil || n != 4000 {
		return lay, errors.New("keyslot af stripes")
	}
	area2, err := object(slot, "area")
	if err != nil {
		return lay, err
	}
	if err := onlyKeys("keyslot area", area2, "type", "offset", "size", "encryption", "key_size"); err != nil {
		return lay, err
	}
	if err := wantString("keyslot area type", area2, "type", "raw"); err != nil {
		return lay, err
	}
	// A keyslot stored with another cipher (cipher_null) gives up the
	// volume key to anyone who can read the disk image.
	if err := wantString("keyslot area encryption", area2, "encryption", vaultCipher); err != nil {
		return lay, err
	}
	if _, err := keySize(area2); err != nil {
		return lay, fmt.Errorf("keyslot area: %w", err)
	}
	if lay.areaOffset, err = decimal(area2, "offset"); err != nil {
		return lay, fmt.Errorf("keyslot area: %w", err)
	}
	if lay.areaSize, err = decimal(area2, "size"); err != nil {
		return lay, fmt.Errorf("keyslot area: %w", err)
	}
	kdf, err := object(slot, "kdf")
	if err != nil {
		return lay, err
	}
	if err := checkKDF(kdf); err != nil {
		return lay, err
	}

	segs, err := object(top, "segments")
	if err != nil {
		return lay, err
	}
	if len(segs) != 1 {
		return lay, fmt.Errorf("the header has %d segments, not one", len(segs))
	}
	seg, err := object(segs, "0")
	if err != nil {
		return lay, err
	}
	if err := onlyKeys("segment", seg, "type", "offset", "size", "iv_tweak", "encryption", "sector_size"); err != nil {
		return lay, err
	}
	if err := wantString("segment type", seg, "type", "crypt"); err != nil {
		return lay, err
	}
	if err := wantString("segment encryption", seg, "encryption", vaultCipher); err != nil {
		return lay, err
	}
	if err := wantString("segment size", seg, "size", "dynamic"); err != nil {
		return lay, err
	}
	if err := wantString("segment iv_tweak", seg, "iv_tweak", "0"); err != nil {
		return lay, err
	}
	if lay.sectorSize, err = integer(seg["sector_size"]); err != nil || (lay.sectorSize != 512 && lay.sectorSize != 4096) {
		return lay, errors.New("segment sector size")
	}
	if lay.dataOffset, err = decimal(seg, "offset"); err != nil {
		return lay, fmt.Errorf("segment: %w", err)
	}
	if lay.dataOffset%4096 != 0 || lay.dataOffset > luksMaxDataOff {
		return lay, fmt.Errorf("segment offset %d", lay.dataOffset)
	}
	if lay.areaSize > maxKeyArea {
		return lay, fmt.Errorf("keyslot area of %d bytes is larger than a vault's", lay.areaSize)
	}
	if lay.areaOffset < 2*hdrSize || lay.areaSize == 0 || lay.areaOffset > luksMaxDataOff || lay.areaOffset+lay.areaSize > lay.dataOffset {
		return lay, errors.New("keyslot area is outside the header")
	}

	digs, err := object(top, "digests")
	if err != nil {
		return lay, err
	}
	if len(digs) != 1 {
		return lay, fmt.Errorf("the header has %d digests, not one", len(digs))
	}
	for id := range digs {
		dig, err := object(digs, id)
		if err != nil {
			return lay, err
		}
		if err := onlyKeys("digest", dig, "type", "keyslots", "segments", "hash", "iterations", "salt", "digest"); err != nil {
			return lay, err
		}
		if err := wantString("digest type", dig, "type", "pbkdf2"); err != nil {
			return lay, err
		}
		if err := wantString("digest hash", dig, "hash", "sha256", "sha512"); err != nil {
			return lay, err
		}
		if n, err := integer(dig["iterations"]); err != nil || n == 0 || n > maxIterations {
			return lay, errors.New("digest iterations")
		}
		if !oneString(dig["keyslots"], slotID) || !oneString(dig["segments"], "0") {
			return lay, errors.New("the digest does not join the keyslot and the segment")
		}
		for _, k := range []string{"salt", "digest"} {
			if s, ok := dig[k].(string); !ok || s == "" {
				return lay, fmt.Errorf("digest %s", k)
			}
		}
	}

	cfg, err := object(top, "config")
	if err != nil {
		return lay, err
	}
	if err := onlyKeys("config", cfg, "json_size", "keyslots_size", "flags", "requirements"); err != nil {
		return lay, err
	}
	if n, err := decimal(cfg, "json_size"); err != nil || n != hdrSize-luksBinSize {
		return lay, errors.New("config json_size")
	}
	if _, err := decimal(cfg, "keyslots_size"); err != nil {
		return lay, fmt.Errorf("config: %w", err)
	}
	if f, ok := cfg["flags"]; ok {
		if l, isList := f.([]any); !isList || len(l) != 0 {
			return lay, errors.New("the header has flags")
		}
	}
	if _, ok := cfg["requirements"]; ok {
		return lay, errors.New("the header has requirements")
	}
	return lay, nil
}

func checkKDF(kdf map[string]any) error {
	typ, _ := kdf["type"].(string)
	switch typ {
	case "pbkdf2":
		if err := onlyKeys("keyslot kdf", kdf, "type", "hash", "iterations", "salt"); err != nil {
			return err
		}
		if err := wantString("keyslot kdf hash", kdf, "hash", "sha256", "sha512"); err != nil {
			return err
		}
		if n, err := integer(kdf["iterations"]); err != nil || n == 0 || n > maxIterations {
			return errors.New("keyslot kdf iterations")
		}
	case "argon2i", "argon2id":
		// Disks formatted before the key stretch was fixed. The bounds
		// keep a header from asking for more memory than the vault has.
		if err := onlyKeys("keyslot kdf", kdf, "type", "time", "memory", "cpus", "salt"); err != nil {
			return err
		}
		if n, err := integer(kdf["time"]); err != nil || n == 0 || n > 64 {
			return errors.New("keyslot kdf time")
		}
		if n, err := integer(kdf["memory"]); err != nil || n == 0 || n > argonLimitKiB(guestMemKiB()) {
			return errors.New("keyslot kdf memory")
		}
		if n, err := integer(kdf["cpus"]); err != nil || n == 0 || n > 64 {
			return errors.New("keyslot kdf cpus")
		}
	default:
		return fmt.Errorf("keyslot kdf type %q", typ)
	}
	if s, ok := kdf["salt"].(string); !ok || s == "" {
		return errors.New("keyslot kdf salt")
	}
	return nil
}

// keySize reads key_size: an aes-xts key of 256 or 512 bits.
func keySize(o map[string]any) (int, error) {
	n, err := integer(o["key_size"])
	if err != nil || (n != 32 && n != 64) {
		return 0, errors.New("key size")
	}
	return int(n), nil
}

func onlyKeys(what string, o map[string]any, allow ...string) error {
	for k := range o {
		ok := false
		for _, a := range allow {
			ok = ok || a == k
		}
		if !ok {
			return fmt.Errorf("%s has an unexpected field %q", what, k)
		}
	}
	return nil
}

func object(o map[string]any, key string) (map[string]any, error) {
	m, ok := o[key].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("no %s", key)
	}
	return m, nil
}

func wantString(what string, o map[string]any, key string, allowed ...string) error {
	s, ok := o[key].(string)
	for _, a := range allowed {
		if ok && s == a {
			return nil
		}
	}
	return fmt.Errorf("%s is %q", what, fmt.Sprint(o[key]))
}

// integer reads a JSON number written as plain digits.
func integer(v any) (uint64, error) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, errors.New("not a number")
	}
	return plainDigits(string(n))
}

// decimal reads a number LUKS2 stores as a string of digits.
func decimal(o map[string]any, key string) (uint64, error) {
	s, ok := o[key].(string)
	if !ok {
		return 0, fmt.Errorf("no %s", key)
	}
	n, err := plainDigits(s)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return n, nil
}

func plainDigits(s string) (uint64, error) {
	if s == "" || len(s) > 19 || (len(s) > 1 && s[0] == '0') {
		return 0, errors.New("not a plain number")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("not a plain number")
		}
	}
	return strconv.ParseUint(s, 10, 64)
}

func oneString(v any, want string) bool {
	l, ok := v.([]any)
	if !ok || len(l) != 1 {
		return false
	}
	s, ok := l[0].(string)
	return ok && s == want
}

// strictObject parses one JSON object and nothing after it. Unlike
// encoding/json's own decoding, a name given twice in an object is an
// error: two readers could otherwise each believe a different value.
func strictObject(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := strictValue(dec, 0)
	if err != nil {
		return nil, fmt.Errorf("metadata: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("metadata: data after the object")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("metadata is not an object")
	}
	return m, nil
}

func strictValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 16 {
		return nil, errors.New("nested too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch d {
	case '{':
		m := map[string]any{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, err
			}
			k, ok := kt.(string)
			if !ok {
				return nil, errors.New("bad field name")
			}
			if _, dup := m[k]; dup {
				return nil, fmt.Errorf("field %q is given twice", k)
			}
			if m[k], err = strictValue(dec, depth+1); err != nil {
				return nil, err
			}
		}
		_, err := dec.Token()
		return m, err
	case '[':
		l := []any{}
		for dec.More() {
			v, err := strictValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			l = append(l, v)
		}
		_, err := dec.Token()
		return l, err
	}
	return nil, errors.New("unexpected delimiter")
}

// vaultHeader is a disk's LUKS2 header after every check.
type vaultHeader struct {
	copy   *luksCopy
	layout luksLayout
	ready  bool // the first format finished
}

// readVaultHeader reads and judges the header of the disk r. errNoHeader
// means there is none; any other error is a header that is refused.
func readVaultHeader(r io.ReaderAt) (*vaultHeader, error) {
	c, err := pickCopy(r)
	if err != nil {
		return nil, err
	}
	lay, err := checkMeta(c.json, c.size)
	if err != nil {
		return nil, err
	}
	return &vaultHeader{copy: c, layout: lay, ready: c.label() == readyLabel}, nil
}

// detached writes the header cryptsetup opens the disk with: both copies
// made from the one that was checked, and the keyslot's stored key from
// the disk r. It is as long as the header on the disk; the rest is holes.
func (h *vaultHeader) detached(r io.ReaderAt, w io.WriterAt) error {
	for i, magic := range [][]byte{luksMagic1, luksMagic2} {
		c := *h.copy
		off := uint64(i) * c.size
		copy(c.bin[:6], magic)
		binary.BigEndian.PutUint64(c.bin[256:264], off)
		clear(c.bin[448:512])
		sum := c.checksum()
		copy(c.bin[448:], sum[:])
		if _, err := w.WriteAt(c.bin[:], int64(off)); err != nil {
			return err
		}
		if _, err := w.WriteAt(c.json, int64(off)+luksBinSize); err != nil {
			return err
		}
	}
	key := make([]byte, h.layout.areaSize)
	if _, err := r.ReadAt(key, int64(h.layout.areaOffset)); err != nil {
		return fmt.Errorf("keyslot area: %w", err)
	}
	if _, err := w.WriteAt(key, int64(h.layout.areaOffset)); err != nil {
		return err
	}
	// The last byte gives the file the header's full length.
	if end := int64(h.layout.dataOffset); end > int64(h.layout.areaOffset+h.layout.areaSize) {
		if _, err := w.WriteAt([]byte{0}, end-1); err != nil {
			return err
		}
	}
	return nil
}

// diskStep is what an unlock does to the data disk before it is mounted.
type diskStep int

const (
	stepOpen   diskStep = iota // formatted and marked: just open it
	stepFormat                 // luksFormat, then make the filesystem and mark
	stepCheck                  // open it and look for a filesystem
)

// planDisk decides what to do with a disk. headerErr is what
// readVaultHeader said: nil for a header that passed every check.
//
// A disk is formatted only when the host says the vault is new. Then a
// disk with no header, or with whatever a stopped first format left, never
// held data and is formatted (again). When the vault is not new, a disk
// without a good header is refused: a header that was wiped or rewritten
// on the host must not make the vault start over on a disk the host can
// read. A good header without the ready mark is opened and looked at
// (stepCheck): see afterCheck.
func planDisk(headerErr error, ready, isNew bool) (diskStep, error) {
	switch {
	case headerErr == nil && ready:
		return stepOpen, nil
	case headerErr == nil:
		return stepCheck, nil
	case isNew:
		return stepFormat, nil
	case errors.Is(headerErr, errNoHeader):
		return 0, errors.New("disk: the vault's disk has no LUKS2 header, and the vault is not new: it is not formatted again")
	default:
		return 0, fmt.Errorf("disk: the vault's disk header is refused: %w", headerErr)
	}
}

// afterCheck decides what follows opening a disk that has no ready mark.
// With a filesystem it is a disk from before the mark existed: it is kept
// and marked. Without one, a first unlock stopped before the filesystem
// was made: it is made now, but only for a new vault.
func afterCheck(hasFS, isNew bool) (makeFS bool, err error) {
	switch {
	case hasFS:
		return false, nil
	case isNew:
		return true, nil
	default:
		return false, errors.New("disk: the vault's disk has no filesystem, and the vault is not new: it is not formatted again")
	}
}

// hasExt4 reports whether r (the opened mapper device) starts with an ext
// superblock: the magic 0xEF53 at byte 1080.
func hasExt4(r io.ReaderAt) bool {
	var m [2]byte
	if _, err := r.ReadAt(m[:], 1080); err != nil {
		return false
	}
	return m[0] == 0x53 && m[1] == 0xef
}
