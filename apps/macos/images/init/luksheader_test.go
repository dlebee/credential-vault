package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// vaultMeta is the metadata a vault's own format writes.
const vaultMeta = `{"keyslots":{"0":{"type":"luks2","key_size":64,"af":{"type":"luks1","stripes":4000,"hash":"sha256"},"area":{"type":"raw","offset":"32768","size":"258048","encryption":"aes-xts-plain64","key_size":64},"kdf":{"type":"pbkdf2","hash":"sha256","iterations":1000,"salt":"c2FsdA=="}}},"tokens":{},"segments":{"0":{"type":"crypt","offset":"16777216","size":"dynamic","iv_tweak":"0","encryption":"aes-xts-plain64","sector_size":512}},"digests":{"0":{"type":"pbkdf2","keyslots":["0"],"segments":["0"],"hash":"sha256","iterations":1000,"salt":"c2FsdA==","digest":"ZGlnZXN0"}},"config":{"json_size":"12288","keyslots_size":"16744448"}}`

const hdr16k = 16384

// headerCopy is one LUKS2 header copy with a checksum that holds.
func headerCopy(second bool, seqid uint64, label, meta string) []byte {
	b := make([]byte, hdr16k)
	magic, off := luksMagic1, uint64(0)
	if second {
		magic, off = luksMagic2, hdr16k
	}
	copy(b, magic)
	binary.BigEndian.PutUint16(b[6:8], 2)
	binary.BigEndian.PutUint64(b[8:16], hdr16k)
	binary.BigEndian.PutUint64(b[16:24], seqid)
	copy(b[24:72], label)
	copy(b[72:104], "sha256")
	copy(b[168:208], "0f3a6f6e-58f4-4a60-9a53-6b8f2f1c9d11")
	binary.BigEndian.PutUint64(b[256:264], off)
	copy(b[luksBinSize:], meta)
	sum := sha256.Sum256(b)
	copy(b[448:], sum[:])
	return b
}

// vaultDiskImage is the start of a disk: both header copies and the
// keyslot's stored key.
func vaultDiskImage(first, second []byte) []byte {
	img := make([]byte, 32768+258048)
	copy(img, first)
	copy(img[hdr16k:], second)
	for i := 32768; i < len(img); i++ {
		img[i] = byte(i)
	}
	return img
}

func goodDisk(label string) []byte {
	return vaultDiskImage(headerCopy(false, 3, label, vaultMeta), headerCopy(true, 3, label, vaultMeta))
}

func TestReadVaultHeader(t *testing.T) {
	h, err := readVaultHeader(bytes.NewReader(goodDisk(readyLabel)))
	if err != nil {
		t.Fatal(err)
	}
	want := luksLayout{keyBytes: 64, sectorSize: 512, dataOffset: 16777216, areaOffset: 32768, areaSize: 258048}
	if h.layout != want || !h.ready {
		t.Fatalf("layout %+v, ready %v", h.layout, h.ready)
	}
	if h, err := readVaultHeader(bytes.NewReader(goodDisk(""))); err != nil || h.ready {
		t.Fatalf("no label: %v", err)
	}
	// A disk from before the key stretch was fixed, with a 256-bit key.
	old := strings.Replace(vaultMeta, `"kdf":{"type":"pbkdf2","hash":"sha256","iterations":1000,"salt":"c2FsdA=="}`, `"kdf":{"type":"argon2id","time":4,"memory":1048576,"cpus":4,"salt":"c2FsdA=="}`, 1)
	old = strings.Replace(old, `{"type":"luks2","key_size":64`, `{"type":"luks2","key_size":32`, 1)
	h, err = readVaultHeader(bytes.NewReader(vaultDiskImage(headerCopy(false, 1, "", old), headerCopy(true, 1, "", old))))
	if err != nil || h.layout.keyBytes != 32 {
		t.Fatalf("older disk: %v", err)
	}
}

// A header rewritten on the host is refused before the key is used.
func TestCheckMetaRefusesWhatAVaultDoesNotWrite(t *testing.T) {
	cases := []struct {
		name, old, new, want string
	}{
		{"data in the clear", `"iv_tweak":"0","encryption":"aes-xts-plain64"`, `"iv_tweak":"0","encryption":"cipher_null-ecb"`, "segment encryption"},
		{"another data cipher", `"iv_tweak":"0","encryption":"aes-xts-plain64"`, `"iv_tweak":"0","encryption":"aes-cbc-plain"`, "segment encryption"},
		{"stored key in the clear", `"size":"258048","encryption":"aes-xts-plain64"`, `"size":"258048","encryption":"cipher_null-ecb"`, "keyslot area encryption"},
		{"two keyslots", `"keyslots":{"0":`, `"keyslots":{"1":{"type":"luks2","key_size":64,"af":{"type":"luks1","stripes":4000,"hash":"sha256"},"area":{"type":"raw","offset":"290816","size":"258048","encryption":"cipher_null-ecb","key_size":64},"kdf":{"type":"pbkdf2","hash":"sha256","iterations":1000,"salt":"c2FsdA=="}},"0":`, "2 keyslots"},
		{"no keyslot", `"keyslots":{"0":{"type":"luks2","key_size":64,"af":{"type":"luks1","stripes":4000,"hash":"sha256"},"area":{"type":"raw","offset":"32768","size":"258048","encryption":"aes-xts-plain64","key_size":64},"kdf":{"type":"pbkdf2","hash":"sha256","iterations":1000,"salt":"c2FsdA=="}}}`, `"keyslots":{}`, "0 keyslots"},
		{"a token", `"tokens":{}`, `"tokens":{"0":{"type":"systemd-tpm2","keyslots":["0"]}}`, "tokens"},
		{"another keyslot type", `{"type":"luks2","key_size":64`, `{"type":"reencrypt","key_size":64`, "keyslot type"},
		{"a short key", `{"type":"luks2","key_size":64`, `{"type":"luks2","key_size":16`, "key size"},
		{"an integrity profile", `"sector_size":512}`, `"sector_size":512,"integrity":{"type":"hmac(sha256)"}}`, `unexpected field "integrity"`},
		{"segment flags", `"sector_size":512}`, `"sector_size":512,"flags":["backup-final"]}`, `unexpected field "flags"`},
		{"two segments", `"segments":{"0":`, `"segments":{"1":{"type":"linear","offset":"0","size":"4096"},"0":`, "2 segments"},
		{"a linear segment", `"segments":{"0":{"type":"crypt"`, `"segments":{"0":{"type":"linear"`, "segment type"},
		{"shifted sector numbers", `"iv_tweak":"0"`, `"iv_tweak":"8"`, "iv_tweak"},
		{"data starting inside the header", `"offset":"16777216"`, `"offset":"4096"`, "outside the header"},
		{"data offset far away", `"offset":"16777216"`, `"offset":"1099511627776"`, "segment offset"},
		{"a sector size no disk has", `"sector_size":512`, `"sector_size":1024`, "sector size"},
		{"requirements", `"config":{`, `"config":{"requirements":{"mandatory":["online-reencrypt"]},`, "requirements"},
		{"flags", `"config":{`, `"config":{"flags":["allow-discards"],`, "flags"},
		{"digest of nothing", `"keyslots":["0"],"segments":["0"]`, `"keyslots":[],"segments":["0"]`, "digest does not join"},
		{"an unknown part", `"tokens":{}`, `"tokens":{},"extra":{}`, `unexpected field "extra"`},
		{"an unknown keyslot field", `"kdf":{"type":"pbkdf2"`, `"mode":"x","kdf":{"type":"pbkdf2"`, `unexpected field "mode"`},
		{"a stored key far larger than a vault's", `"offset":"32768","size":"258048"`, `"offset":"32768","size":"16744448"`, "larger than a vault's"},
		{"a key stretch that eats the memory", `"kdf":{"type":"pbkdf2","hash":"sha256","iterations":1000,`, `"kdf":{"type":"argon2id","time":4,"memory":8388608,"cpus":4,`, "kdf memory"},
		// Two readers must not each believe a different value.
		{"a field given twice", `"iv_tweak":"0","encryption":"aes-xts-plain64"`, `"iv_tweak":"0","encryption":"cipher_null-ecb","encryption":"aes-xts-plain64"`, "given twice"},
		{"a field in another case", `"iv_tweak":"0","encryption":"aes-xts-plain64"`, `"iv_tweak":"0","encryption":"cipher_null-ecb","Encryption":"aes-xts-plain64"`, "segment"},
		{"a number in another form", `"key_size":64,"af"`, `"key_size":6.4e1,"af"`, "key size"},
		{"text after the metadata", `"keyslots_size":"16744448"}}`, `"keyslots_size":"16744448"}} {"keyslots":{}}`, "after the object"},
	}
	if _, err := checkMeta([]byte(vaultMeta), hdr16k); err != nil {
		t.Fatalf("a vault's own metadata: %v", err)
	}
	for _, c := range cases {
		meta := strings.Replace(vaultMeta, c.old, c.new, 1)
		if meta == vaultMeta {
			t.Fatalf("%s: the case changes nothing", c.name)
		}
		_, err := checkMeta([]byte(meta), hdr16k)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
		// The same through the whole header, checksums and all.
		disk := vaultDiskImage(headerCopy(false, 3, readyLabel, meta), headerCopy(true, 3, readyLabel, meta))
		if _, err := readVaultHeader(bytes.NewReader(disk)); err == nil || errors.Is(err, errNoHeader) {
			t.Errorf("%s: header: %v", c.name, err)
		}
	}
}

// cryptsetup takes the copy with the higher sequence number, or the only
// one whose checksum holds. Whichever it would take is the one judged.
func TestPickCopy(t *testing.T) {
	null := strings.Replace(vaultMeta, `"iv_tweak":"0","encryption":"aes-xts-plain64"`, `"iv_tweak":"0","encryption":"cipher_null-ecb"`, 1)
	broken := headerCopy(false, 9, readyLabel, vaultMeta)
	broken[100] ^= 1 // the checksum no longer holds

	for _, c := range []struct {
		name    string
		disk    []byte
		refused bool
	}{
		{"second copy newer and rewritten", vaultDiskImage(headerCopy(false, 3, readyLabel, vaultMeta), headerCopy(true, 4, readyLabel, null)), true},
		{"first copy damaged, second rewritten", vaultDiskImage(broken, headerCopy(true, 3, readyLabel, null)), true},
		{"first copy damaged, second good", vaultDiskImage(broken, headerCopy(true, 3, readyLabel, vaultMeta)), false},
		{"second copy damaged", vaultDiskImage(headerCopy(false, 3, readyLabel, vaultMeta), broken), false},
		{"second copy older and rewritten", vaultDiskImage(headerCopy(false, 3, readyLabel, vaultMeta), headerCopy(true, 2, readyLabel, null)), false},
	} {
		_, err := readVaultHeader(bytes.NewReader(c.disk))
		if (err != nil) != c.refused {
			t.Errorf("%s: err %v", c.name, err)
		}
	}

	for name, disk := range map[string][]byte{
		"zeroed disk": make([]byte, 1<<20),
		"empty disk":  nil,
		"both copies damaged": func() []byte {
			d := goodDisk(readyLabel)
			d[100] ^= 1
			d[hdr16k+100] ^= 1
			return d
		}(),
	} {
		_, err := readVaultHeader(bytes.NewReader(disk))
		if err == nil {
			t.Errorf("%s: a header was found", name)
		}
		if name != "both copies damaged" && !errors.Is(err, errNoHeader) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Another LUKS version is not a vault's header.
	luks1 := goodDisk("")
	binary.BigEndian.PutUint16(luks1[6:8], 1)
	binary.BigEndian.PutUint16(luks1[hdr16k+6:hdr16k+8], 1)
	if _, err := readVaultHeader(bytes.NewReader(luks1)); err == nil {
		t.Error("LUKS1 was accepted")
	}
}

// What cryptsetup opens the disk with holds only what was judged: both
// copies are made from the chosen one, whatever the other one said.
func TestDetachedHeader(t *testing.T) {
	null := strings.Replace(vaultMeta, `"iv_tweak":"0","encryption":"aes-xts-plain64"`, `"iv_tweak":"0","encryption":"cipher_null-ecb"`, 1)
	disk := vaultDiskImage(headerCopy(false, 3, readyLabel, vaultMeta), headerCopy(true, 2, readyLabel, null))
	h, err := readVaultHeader(bytes.NewReader(disk))
	if err != nil {
		t.Fatal(err)
	}
	var out memFile
	if err := h.detached(bytes.NewReader(disk), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.b) != 16777216 {
		t.Fatalf("header copy is %d bytes", len(out.b))
	}
	if bytes.Contains(out.b, []byte("cipher_null")) {
		t.Fatal("the copy carries metadata that was not judged")
	}
	first, err := readCopy(bytes.NewReader(out.b), 0, false)
	if err != nil {
		t.Fatal(err)
	}
	second, err := readCopy(bytes.NewReader(out.b), hdr16k, true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.json, second.json) || first.seqid != second.seqid || first.label() != readyLabel {
		t.Fatal("the two copies differ")
	}
	if !bytes.Equal(out.b[32768:32768+258048], disk[32768:32768+258048]) {
		t.Fatal("the keyslot's stored key was not copied")
	}
	// The copy is judged the same as the disk.
	again, err := readVaultHeader(bytes.NewReader(out.b))
	if err != nil || again.layout != h.layout {
		t.Fatalf("the copy: %v", err)
	}
}

type memFile struct{ b []byte }

func (m *memFile) WriteAt(p []byte, off int64) (int, error) {
	if need := int(off) + len(p); need > len(m.b) {
		m.b = append(m.b, make([]byte, need-len(m.b))...)
	}
	copy(m.b[off:], p)
	return len(p), nil
}

func TestPlanDisk(t *testing.T) {
	refused := errors.New("segment encryption is \"cipher_null-ecb\"")
	cases := []struct {
		name      string
		headerErr error
		ready     bool
		isNew     bool
		want      diskStep
		wantErr   string
	}{
		{"finished disk", nil, true, false, stepOpen, ""},
		{"finished disk, host still says new", nil, true, true, stepOpen, ""},
		// From before the mark, or a first unlock stopped before mkfs.
		{"good header, no mark", nil, false, false, stepCheck, ""},
		{"good header, no mark, new", nil, false, true, stepCheck, ""},
		{"new disk", errNoHeader, false, true, stepFormat, ""},
		// Cut off inside luksFormat: a header nobody can open.
		{"new disk, stopped format", errors.New("the header has 0 keyslots, not one"), false, true, stepFormat, ""},
		// Not new: a disk is never formatted because of what its header says.
		{"header wiped", errNoHeader, false, false, 0, "not formatted again"},
		{"header rewritten", refused, false, false, 0, "cipher_null"},
		{"header rewritten, mark cleared", refused, false, false, 0, "refused"},
	}
	for _, c := range cases {
		got, err := planDisk(c.headerErr, c.ready, c.isNew)
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%s: err %v, want %q", c.name, err, c.wantErr)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("%s: got %v, %v, want %v", c.name, got, err, c.want)
		}
	}
}

// An opened disk without the mark: a filesystem means an older finished
// disk (mark it). None means mkfs never finished: it is made only for a
// new vault, never on a disk that may have held data.
func TestAfterCheck(t *testing.T) {
	if mk, err := afterCheck(true, false); err != nil || mk {
		t.Fatalf("older disk: %v, %v", mk, err)
	}
	if mk, err := afterCheck(true, true); err != nil || mk {
		t.Fatalf("filesystem already there: %v, %v", mk, err)
	}
	if mk, err := afterCheck(false, true); err != nil || !mk {
		t.Fatalf("stopped first unlock: %v, %v", mk, err)
	}
	if mk, err := afterCheck(false, false); err == nil || mk {
		t.Fatal("a disk that is not new would be formatted")
	}
}

// Only the ext magic decides.
func TestHasExt4(t *testing.T) {
	img := make([]byte, 4096)
	if hasExt4(bytes.NewReader(img)) {
		t.Fatal("zeroed device has a filesystem")
	}
	img[1080], img[1081] = 0x53, 0xef
	if !hasExt4(bytes.NewReader(img)) {
		t.Fatal("ext superblock not found")
	}
	if hasExt4(bytes.NewReader(img[:1000])) {
		t.Fatal("short device has a filesystem")
	}
}

// A header may not name more memory for its key stretch than the vault
// can give, and never more than a vault's own stored key to read.
func TestHeaderCannotAskForTheVaultsMemory(t *testing.T) {
	defer func(f func() uint64) { guestMemKiB = f }(guestMemKiB)
	argon := func(kib string) string {
		return strings.Replace(vaultMeta, `"kdf":{"type":"pbkdf2","hash":"sha256","iterations":1000,`, `"kdf":{"type":"argon2id","time":4,"memory":`+kib+`,"cpus":4,`, 1)
	}
	for _, tc := range []struct {
		name   string
		memKiB uint64
		ask    string
		ok     bool
	}{
		// What the earlier app's format chose in a vault of the default
		// size, opened in one: at most half its memory.
		{"an earlier disk in a default vault", 2 * 1024 * 1024, "1048576", true},
		{"an earlier disk made in a small vault", 500 * 1024, "250000", true},
		{"more than a small vault has", 500 * 1024, "1048576", false},
		{"nearly all of a small vault", 500 * 1024, "480000", false},
		{"more than any vault may use", 32 * 1024 * 1024, "1048577", false},
		{"memory unknown", 0, "1048576", true},
		{"memory unknown, too much", 0, "1048577", false},
	} {
		guestMemKiB = func() uint64 { return tc.memKiB }
		_, err := checkMeta([]byte(argon(tc.ask)), hdr16k)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
		if err != nil && !strings.Contains(err.Error(), "kdf memory") {
			t.Errorf("%s: refused for another reason: %v", tc.name, err)
		}
	}

	// The stored key of a vault's own format, with either key size, and
	// the largest one read.
	guestMemKiB = func() uint64 { return 0 }
	for size, ok := range map[string]bool{"258048": true, "131072": true, "1048576": true, "1052672": false} {
		meta := strings.Replace(vaultMeta, `"offset":"32768","size":"258048"`, `"offset":"32768","size":"`+size+`"`, 1)
		if _, err := checkMeta([]byte(meta), hdr16k); (err == nil) != ok {
			t.Errorf("stored key of %s bytes: %v", size, err)
		}
	}
}

func TestMemTotal(t *testing.T) {
	if got := memTotalKiB([]byte("MemFree:  12 kB\nMemTotal:        2014436 kB\nMemAvailable: 1 kB\n")); got != 2014436 {
		t.Fatal(got)
	}
	for _, bad := range []string{"", "MemTotal:\n", "MemTotal: lots kB\n", "Other: 5 kB\n"} {
		if got := memTotalKiB([]byte(bad)); got != 0 {
			t.Errorf("%q: %d", bad, got)
		}
	}
}
