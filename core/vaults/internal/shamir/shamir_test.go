package shamir

import (
	"bytes"
	"crypto/rand"
	"testing"
)

// Fixed vectors, computed by hand from the polynomial y = s + c1*x (+ c2*x^2)
// over GF(2^8) with the AES reduction polynomial. They pin the field, so a
// future change of library or field cannot silently break stored shares.
func TestVectors(t *testing.T) {
	// k=2: y = 0x2a + 0x07*x. x=1 -> 0x2a ^ 0x07 = 0x2d. x=2 -> 0x2a ^ (0x07*2=0x0e) = 0x24.
	// x=3 -> 0x2a ^ (0x07*3 = 0x09) = 0x23.
	sh, _ := SplitAt([]byte{0x2a}, []byte{1, 2, 3}, [][]byte{{0x07}})
	want := []byte{0x2d, 0x24, 0x23}
	for i, s := range sh {
		if s.Y[0] != want[i] {
			t.Fatalf("x=%d: got %#x want %#x", s.X, s.Y[0], want[i])
		}
	}
	// k=3: y = 0x53 + 0xca*x + 0x01*x^2. x=1 -> 0x53^0xca^0x01 = 0x98.
	// x=2 -> 0x53 ^ (0xca*2 = 0x8f ^ 0x1b... computed below) ^ (x^2 = 4).
	// 0xca*2: 0xca<<1 = 0x194 -> low byte 0x94 ^ 0x1b = 0x8f. So x=2 -> 0x53^0x8f^0x04 = 0xd8.
	sh, _ = SplitAt([]byte{0x53}, []byte{1, 2}, [][]byte{{0xca, 0x01}})
	if sh[0].Y[0] != 0x98 || sh[1].Y[0] != 0xd8 {
		t.Fatalf("k=3 vectors: %#x %#x", sh[0].Y[0], sh[1].Y[0])
	}
	// The field itself: AES test pair 0x57 * 0x83 = 0xc1, and inverse of 0x53 is 0xca.
	if mul(0x57, 0x83) != 0xc1 || inv(0x53) != 0xca || mul(0x53, 0xca) != 1 {
		t.Fatal("GF(2^8) arithmetic does not match the AES field")
	}
}

func TestRoundTripEverySubset(t *testing.T) {
	secret := make([]byte, 32)
	rand.Read(secret)
	for n := 1; n <= 5; n++ {
		for k := 1; k <= n; k++ {
			sh, err := Split(secret, n, k)
			if err != nil {
				t.Fatal(err)
			}
			for mask := 1; mask < 1<<n; mask++ {
				var sub []Share
				for i := 0; i < n; i++ {
					if mask>>i&1 == 1 {
						sub = append(sub, sh[i])
					}
				}
				got, err := Combine(sub)
				if err != nil {
					t.Fatal(err)
				}
				if len(sub) >= k && !bytes.Equal(got, secret) {
					t.Fatalf("n=%d k=%d subset %b: did not rebuild", n, k, mask)
				}
				if len(sub) < k && bytes.Equal(got, secret) {
					t.Fatalf("n=%d k=%d subset %b: %d shares rebuilt the secret", n, k, mask, len(sub))
				}
			}
		}
	}
}

func TestK1ShareIsTheSecretAndNeedsNoRandomness(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	sh, _ := Split(secret, 3, 1)
	for _, s := range sh {
		if !bytes.Equal(s.Y, secret) {
			t.Fatal("k=1 share differs from the secret")
		}
	}
}

func TestOneShareOfTwoLooksUniform(t *testing.T) {
	// 2-of-2 on a fixed secret: share 1's bytes must not depend on the secret.
	// Crude check: over many splits the first byte of share 1 takes many values.
	seen := map[byte]bool{}
	for i := 0; i < 2000; i++ {
		sh, _ := Split([]byte{0x42}, 2, 2)
		seen[sh[0].Y[0]] = true
	}
	if len(seen) < 200 {
		t.Fatalf("share 1 took only %d distinct values over 2000 splits", len(seen))
	}
}

func TestBadInput(t *testing.T) {
	if _, err := Split(nil, 1, 1); err == nil {
		t.Fatal("empty secret accepted")
	}
	if _, err := Split([]byte{1}, 2, 3); err == nil {
		t.Fatal("k>n accepted")
	}
	if _, err := Split([]byte{1}, 256, 2); err == nil {
		t.Fatal("n>255 accepted")
	}
	a := Share{X: 1, Y: []byte{1}}
	for name, in := range map[string][]Share{
		"none":     nil,
		"dup x":    {a, a},
		"zero x":   {{X: 0, Y: []byte{1}}, a},
		"len diff": {a, {X: 2, Y: []byte{1, 2}}},
		"empty y":  {{X: 1}},
	} {
		if _, err := Combine(in); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}
