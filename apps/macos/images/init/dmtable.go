package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// After cryptsetup has opened the disk, the kernel is asked what the
// mapping really is (the device-mapper table), and nothing is formatted or
// mounted on a mapping that is not the vault's cipher over the vault's
// disk. The header check comes first; this one does not depend on it.

const (
	dmIoctlSize      = 312        // sizeof(struct dm_ioctl)
	dmTableStatus    = 0xc138fd0c // DM_TABLE_STATUS
	dmStatusTable    = 1 << 4     // DM_STATUS_TABLE_FLAG: the table, not the status
	dmBufferFull     = 1 << 8     // DM_BUFFER_FULL_FLAG
	dmTargetSpecSize = 40         // sizeof(struct dm_target_spec)
	dmNameLen        = 128
)

// dmRequest is the DM_TABLE_STATUS request for the mapping called name,
// with room for the answer.
func dmRequest(name string, size int) ([]byte, error) {
	if len(name) == 0 || len(name) >= dmNameLen || size < dmIoctlSize+dmTargetSpecSize {
		return nil, errors.New("dm: bad request")
	}
	buf := make([]byte, size)
	le := binary.LittleEndian
	le.PutUint32(buf[0:], 4) // interface version 4.0.0
	le.PutUint32(buf[12:], uint32(size))
	le.PutUint32(buf[16:], dmIoctlSize)
	le.PutUint32(buf[28:], dmStatusTable)
	copy(buf[48:48+dmNameLen-1], name)
	return buf, nil
}

// dmTarget is one line of a device-mapper table.
type dmTarget struct {
	start  uint64 // in 512-byte sectors
	length uint64
	kind   string
	params string
}

// parseDMTable reads the kernel's answer to dmRequest.
func parseDMTable(buf []byte) ([]dmTarget, error) {
	if len(buf) < dmIoctlSize {
		return nil, errors.New("dm: short answer")
	}
	le := binary.LittleEndian
	if le.Uint32(buf[28:])&dmBufferFull != 0 {
		return nil, errors.New("dm: the table does not fit")
	}
	start := int(le.Uint32(buf[16:]))
	count := int(le.Uint32(buf[20:]))
	if start < dmIoctlSize || start > len(buf) || count > 16 {
		return nil, errors.New("dm: bad answer")
	}
	var out []dmTarget
	at := start
	for i := 0; i < count; i++ {
		if at < start || at+dmTargetSpecSize > len(buf) {
			return nil, errors.New("dm: bad answer")
		}
		spec := buf[at : at+dmTargetSpecSize]
		kind := spec[24:40]
		if j := bytes.IndexByte(kind, 0); j >= 0 {
			kind = kind[:j]
		}
		params := buf[at+dmTargetSpecSize:]
		j := bytes.IndexByte(params, 0)
		if j < 0 {
			return nil, errors.New("dm: bad answer")
		}
		out = append(out, dmTarget{
			start:  le.Uint64(spec[0:]),
			length: le.Uint64(spec[8:]),
			kind:   string(kind),
			params: string(params[:j]),
		})
		// next is counted from the start of the answer's data.
		at = start + int(le.Uint32(spec[20:]))
	}
	return out, nil
}

// wantMapping is what the vault's mapping must be.
type wantMapping struct {
	device     string // the disk, as "major:minor"
	keyBytes   int
	sectorSize uint64
	dataOffset uint64 // bytes
	diskBytes  uint64 // the whole disk; 0 skips the length check
}

// checkMapping refuses any table but one crypt target that covers the
// vault's data with aes-xts-plain64 and a key of the size the header
// named. cipher_null, another cipher or mode, a missing key, an integrity
// profile, another device or another offset are all refused.
func checkMapping(table []dmTarget, want wantMapping) error {
	if len(table) != 1 {
		return fmt.Errorf("the mapping has %d targets, not one", len(table))
	}
	t := table[0]
	if t.kind != "crypt" {
		return fmt.Errorf("the mapping is %q, not crypt", t.kind)
	}
	f := strings.Fields(t.params)
	if len(f) < 5 {
		return errors.New("the mapping's table is cut short")
	}
	cipher, key, ivOffset, device, offset := f[0], f[1], f[2], f[3], f[4]
	if cipher != vaultCipher {
		return fmt.Errorf("the mapping's cipher is %s, not %s", cipher, vaultCipher)
	}
	if n := dmKeyBytes(key); n != want.keyBytes || (n != 32 && n != 64) {
		return fmt.Errorf("the mapping's key is %d bytes", n)
	}
	if ivOffset != "0" {
		return errors.New("the mapping's sector numbers are shifted")
	}
	if device != want.device {
		return fmt.Errorf("the mapping is over %s, not the vault's disk", device)
	}
	if want.dataOffset == 0 || want.dataOffset%512 != 0 {
		return errors.New("the mapping's offset is not known")
	}
	if offset != strconv.FormatUint(want.dataOffset/512, 10) {
		return fmt.Errorf("the mapping starts at sector %s of the disk", offset)
	}
	if t.start != 0 || t.length == 0 {
		return errors.New("the mapping does not start at its first sector")
	}
	if want.diskBytes != 0 {
		if want.diskBytes < want.dataOffset || t.length > (want.diskBytes-want.dataOffset)/512 {
			return fmt.Errorf("the mapping is %d sectors, more than the disk has", t.length)
		}
	}
	opts := f[5:]
	if len(opts) > 0 {
		n, err := strconv.Atoi(opts[0])
		if err != nil || n != len(opts)-1 {
			return errors.New("the mapping's options are malformed")
		}
		opts = opts[1:]
	}
	sector := uint64(512)
	for _, o := range opts {
		switch {
		case o == "allow_discards", o == "same_cpu_crypt", o == "submit_from_crypt_cpus",
			o == "no_read_workqueue", o == "no_write_workqueue", o == "iv_large_sectors":
		case strings.HasPrefix(o, "sector_size:"):
			n, err := strconv.ParseUint(strings.TrimPrefix(o, "sector_size:"), 10, 32)
			if err != nil {
				return errors.New("the mapping's sector size is malformed")
			}
			sector = n
		default:
			return fmt.Errorf("the mapping has the option %s", strings.SplitN(o, ":", 2)[0])
		}
	}
	if sector != want.sectorSize {
		return fmt.Errorf("the mapping's sector size is %d", sector)
	}
	return nil
}

// dmKeyBytes is the size of the key a crypt table names: ":64:logon:..."
// for a key held in the kernel keyring, or the key itself in hex. "-" (no
// key) and anything else is 0.
func dmKeyBytes(field string) int {
	if strings.HasPrefix(field, ":") {
		parts := strings.SplitN(field[1:], ":", 2)
		n, err := strconv.Atoi(parts[0])
		if err != nil || len(parts) != 2 || parts[1] == "" || n <= 0 {
			return 0
		}
		return n
	}
	if len(field)%2 != 0 {
		return 0
	}
	for i := 0; i < len(field); i++ {
		c := field[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return 0
		}
	}
	return len(field) / 2
}
