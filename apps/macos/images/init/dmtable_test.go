package main

import (
	"encoding/binary"
	"strings"
	"testing"
)

// dmAnswer is what the kernel writes back for a table of the given lines.
func dmAnswer(t *testing.T, name string, targets ...dmTarget) []byte {
	t.Helper()
	buf, err := dmRequest(name, 4096)
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	le.PutUint32(buf[20:], uint32(len(targets)))
	at := dmIoctlSize
	for _, tg := range targets {
		le.PutUint64(buf[at:], tg.start)
		le.PutUint64(buf[at+8:], tg.length)
		copy(buf[at+24:at+40], tg.kind)
		copy(buf[at+dmTargetSpecSize:], tg.params)
		next := (at + dmTargetSpecSize + len(tg.params) + 1 + 7) &^ 7
		le.PutUint32(buf[at+20:], uint32(next-dmIoctlSize))
		at = next
	}
	return buf
}

func TestParseDMTable(t *testing.T) {
	req, err := dmRequest("cvdata", 4096)
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	if le.Uint32(req[0:]) != 4 || le.Uint32(req[12:]) != 4096 || le.Uint32(req[16:]) != 312 || le.Uint32(req[28:]) != dmStatusTable || string(req[48:54]) != "cvdata" || req[54] != 0 {
		t.Fatalf("request % x", req[:64])
	}
	crypt := dmTarget{0, 8355840, "crypt", "aes-xts-plain64 :64:logon:cryptsetup:0f3a-d0 0 254:0 32768"}
	got, err := parseDMTable(dmAnswer(t, "cvdata", crypt))
	if err != nil || len(got) != 1 || got[0] != crypt {
		t.Fatalf("%+v, %v", got, err)
	}
	two, err := parseDMTable(dmAnswer(t, "cvdata", crypt, dmTarget{8355840, 8, "linear", "254:0 0"}))
	if err != nil || len(two) != 2 || two[1].kind != "linear" || two[1].params != "254:0 0" {
		t.Fatalf("%+v, %v", two, err)
	}
	full := dmAnswer(t, "cvdata", crypt)
	le.PutUint32(full[28:], dmBufferFull)
	if _, err := parseDMTable(full); err == nil {
		t.Fatal("a cut-off table was read")
	}
	if _, err := parseDMTable(full[:100]); err == nil {
		t.Fatal("a short answer was read")
	}
	if _, err := dmRequest(strings.Repeat("x", 128), 4096); err == nil {
		t.Fatal("a name that does not fit")
	}
}

func TestCheckMapping(t *testing.T) {
	const disk = 4 << 30
	want := wantMapping{device: "254:0", keyBytes: 64, sectorSize: 512, dataOffset: 16777216, diskBytes: disk}
	const length = (disk - 16777216) / 512
	key := ":64:logon:cryptsetup:0f3a6f6e-58f4-4a60-9a53-6b8f2f1c9d11-d0"
	hexKey := strings.Repeat("0f", 64)
	cases := []struct {
		name   string
		table  []dmTarget
		refuse string
	}{
		{"the vault's mapping", []dmTarget{{0, length, "crypt", "aes-xts-plain64 " + key + " 0 254:0 32768"}}, ""},
		{"key in the table, with options", []dmTarget{{0, length, "crypt", "aes-xts-plain64 " + hexKey + " 0 254:0 32768 1 allow_discards"}}, ""},
		{"no cipher", []dmTarget{{0, length, "crypt", "cipher_null-ecb - 0 254:0 32768"}}, "cipher"},
		{"null cipher with a key", []dmTarget{{0, length, "crypt", "cipher_null-ecb " + key + " 0 254:0 32768"}}, "cipher"},
		{"another mode", []dmTarget{{0, length, "crypt", "aes-cbc-plain " + key + " 0 254:0 32768"}}, "cipher"},
		{"capi form of the cipher", []dmTarget{{0, length, "crypt", "capi:xts(aes)-plain64 " + key + " 0 254:0 32768"}}, "cipher"},
		{"no key", []dmTarget{{0, length, "crypt", "aes-xts-plain64 - 0 254:0 32768"}}, "key"},
		{"a smaller key than the header named", []dmTarget{{0, length, "crypt", "aes-xts-plain64 :32:logon:cryptsetup:x 0 254:0 32768"}}, "key"},
		{"a key of an odd size", []dmTarget{{0, length, "crypt", "aes-xts-plain64 " + strings.Repeat("0f", 48) + " 0 254:0 32768"}}, "key"},
		{"not a crypt mapping", []dmTarget{{0, length, "linear", "254:0 32768"}}, "not crypt"},
		{"two targets", []dmTarget{{0, 8, "crypt", "aes-xts-plain64 " + key + " 0 254:0 32768"}, {8, length - 8, "linear", "254:0 32776"}}, "targets"},
		{"no target", nil, "targets"},
		{"another device", []dmTarget{{0, length, "crypt", "aes-xts-plain64 " + key + " 0 7:0 32768"}}, "not the vault's disk"},
		{"another offset", []dmTarget{{0, length, "crypt", "aes-xts-plain64 " + key + " 0 254:0 0"}}, "starts at sector"},
		{"shifted sector numbers", []dmTarget{{0, length, "crypt", "aes-xts-plain64 " + key + " 8 254:0 32768"}}, "shifted"},
		{"longer than the disk", []dmTarget{{0, length + 8, "crypt", "aes-xts-plain64 " + key + " 0 254:0 32768"}}, "more than the disk"},
		{"an integrity profile", []dmTarget{{0, length, "crypt", "aes-xts-plain64 " + key + " 0 254:0 32768 1 integrity:28:aead"}}, "option integrity"},
		{"another sector size", []dmTarget{{0, length, "crypt", "aes-xts-plain64 " + key + " 0 254:0 32768 1 sector_size:4096"}}, "sector size"},
		{"options that do not add up", []dmTarget{{0, length, "crypt", "aes-xts-plain64 " + key + " 0 254:0 32768 3 allow_discards"}}, "malformed"},
		{"cut short", []dmTarget{{0, length, "crypt", "aes-xts-plain64 " + key}}, "cut short"},
	}
	for _, c := range cases {
		err := checkMapping(c.table, want)
		if c.refuse == "" {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.refuse) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.refuse)
		}
	}

	// A 4096-byte sector disk names its sector size in the table.
	big := want
	big.sectorSize = 4096
	if err := checkMapping([]dmTarget{{0, length, "crypt", "aes-xts-plain64 " + key + " 0 254:0 32768 2 sector_size:4096 iv_large_sectors"}}, big); err != nil {
		t.Errorf("4096-byte sectors: %v", err)
	}
	if err := checkMapping([]dmTarget{{0, length, "crypt", "aes-xts-plain64 " + key + " 0 254:0 32768"}}, big); err == nil {
		t.Error("512-byte sectors on a header that says 4096")
	}
}
