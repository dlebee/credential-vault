package vaults

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRecoveryCodeVectors(t *testing.T) {
	t.Parallel()
	// Published BIP-39 test vectors for 128-bit entropy.
	cases := []struct {
		ent  []byte
		want string
	}{
		{bytes.Repeat([]byte{0x00}, entropyLen), "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"},
		{bytes.Repeat([]byte{0x7f}, entropyLen), "legal winner thank year wave sausage worth useful legal winner thank yellow"},
		{bytes.Repeat([]byte{0x80}, entropyLen), "letter advice cage absurd amount doctor acoustic avoid letter advice cage above"},
		{bytes.Repeat([]byte{0xff}, entropyLen), "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"},
	}
	for _, tc := range cases {
		got, err := formatCode(tc.ent)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Fatalf("format %x = %q, want %q", tc.ent, got, tc.want)
		}
		back, err := parseCode(got)
		if err != nil {
			t.Fatalf("parse %q: %v", got, err)
		}
		if !bytes.Equal(back, tc.ent) {
			t.Fatalf("parse %q entropy mismatch", got)
		}
	}
}

func TestRecoveryCodeRoundTrip(t *testing.T) {
	t.Parallel()
	ent := []byte{0x9e, 0x88, 0x5d, 0x95, 0x2a, 0xd3, 0x62, 0xca, 0xeb, 0x4e, 0xfe, 0x34, 0xa8, 0xe9, 0x1b, 0xd2}
	code, err := formatCode(ent)
	if err != nil {
		t.Fatal(err)
	}
	words := strings.Fields(code)
	if len(words) != codeWords {
		t.Fatalf("words %d", len(words))
	}
	if code != strings.ToLower(code) || strings.Join(words, " ") != code {
		t.Fatalf("not lowercase single-spaced: %q", code)
	}
	numbered := make([]string, len(words))
	short := make([]string, len(words))
	for i, w := range words {
		numbered[i] = fmt.Sprintf("%d. %s", i+1, w)
		if len(w) > 4 {
			short[i] = w[:4]
		} else {
			short[i] = w
		}
	}
	variants := []string{
		code,
		strings.ToUpper(code),
		"  " + strings.Join(words, "   ") + "\n",
		strings.Join(words, ","),
		strings.Join(words, "-"),
		strings.Join(numbered, "\n"),
		strings.Join(short, " "),
	}
	for _, v := range variants {
		got, err := parseCode(v)
		if err != nil {
			t.Fatalf("parse %q: %v", v, err)
		}
		if !bytes.Equal(got, ent) {
			t.Fatalf("parse %q entropy mismatch", v)
		}
	}
}

func TestRecoveryCodeRejected(t *testing.T) {
	t.Parallel()
	code, err := formatCode(bytes.Repeat([]byte{0xA5}, entropyLen))
	if err != nil {
		t.Fatal(err)
	}
	words := strings.Fields(code)
	swapped := append([]string(nil), words...)
	swapped[0], swapped[1] = swapped[1], swapped[0]
	if swapped[0] == swapped[1] {
		swapped[0], swapped[2] = swapped[2], swapped[0]
	}
	other := append([]string(nil), words...)
	if other[11] == "zoo" {
		other[11] = "abandon"
	} else {
		other[11] = "zoo"
	}
	cases := []struct {
		name string
		code string
	}{
		{"empty", ""},
		{"spaces", "   "},
		{"short", strings.Join(words[:11], " ")},
		{"long", code + " abandon"},
		{"not a word", strings.Replace(code, words[0], "qqqq", 1)},
		{"three letters", strings.Replace(code, words[0], words[0][:3]+"x", 1) + ""},
		{"symbol", code + " !"},
		{"swapped", strings.Join(swapped, " ")},
		{"checksum", strings.Join(other, " ")},
		{"too long", strings.Repeat("a", 600)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseCode(tc.code); !errors.Is(err, ErrMalformedCode) {
				t.Fatalf("error %v", err)
			}
		})
	}
}

func TestHumanDuration(t *testing.T) {
	t.Parallel()
	cases := []struct {
		d    time.Duration
		want string
	}{
		{time.Minute, "1 minute"},
		{4 * time.Minute, "4 minutes"},
		{15 * time.Minute, "15 minutes"},
		{time.Hour, "1 hour"},
		{8 * time.Hour, "8 hours"},
		{24 * time.Hour, "24 hours"},
	}
	for _, tc := range cases {
		if got := human(tc.d); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.d, got, tc.want)
		}
	}
}
