// Package shamir splits a secret into n shares so that any k of them
// rebuild it and fewer than k reveal nothing, over GF(2^8) (AES polynomial
// 0x11b), byte by byte. k=1 is "any one method", k=n is "all methods".
// It returns errors from the random source, checks every share's x value
// (nonzero, unique) and refuses shares of different lengths.
package shamir

import (
	"crypto/rand"
	"errors"
	"fmt"
)

// Share is one piece. X is its nonzero evaluation point.
type Share struct {
	X byte
	Y []byte
}

var (
	ErrParams   = errors.New("shamir: need 1 <= k <= n <= 255 and a non-empty secret")
	ErrShares   = errors.New("shamir: shares are empty, duplicated, have x=0 or differ in length")
	ErrNoShares = errors.New("shamir: no shares")
)

func mul(a, b byte) byte {
	var p byte
	for b > 0 {
		if b&1 == 1 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1b
		}
		b >>= 1
	}
	return p
}

func inv(a byte) byte { // a^254, a != 0
	r := byte(1)
	for i := 0; i < 254; i++ {
		r = mul(r, a)
	}
	return r
}

// Split makes n shares of secret, needing k to combine. x values are 1..n.
func Split(secret []byte, n, k int) ([]Share, error) {
	if len(secret) == 0 || k < 1 || k > n || n > 255 {
		return nil, ErrParams
	}
	shares := make([]Share, n)
	for i := range shares {
		shares[i] = Share{X: byte(i + 1), Y: make([]byte, len(secret))}
	}
	coef := make([]byte, k)
	for b, s := range secret {
		coef[0] = s
		if k > 1 {
			if _, err := rand.Read(coef[1:]); err != nil {
				return nil, fmt.Errorf("shamir: random: %w", err)
			}
		}
		for i := range shares {
			x, y, xp := shares[i].X, byte(0), byte(1)
			for _, c := range coef {
				y ^= mul(c, xp)
				xp = mul(xp, x)
			}
			shares[i].Y[b] = y
		}
	}
	for i := range coef {
		coef[i] = 0
	}
	return shares, nil
}

// SplitAt is Split with chosen x values and coefficients, for test vectors.
// coefs[b] are the k-1 higher coefficients for secret byte b.
func SplitAt(secret []byte, xs []byte, coefs [][]byte) ([]Share, error) {
	shares := make([]Share, len(xs))
	for i, x := range xs {
		shares[i] = Share{X: x, Y: make([]byte, len(secret))}
		for b, s := range secret {
			y, xp := s, byte(1)
			for _, c := range coefs[b] {
				xp = mul(xp, x)
				y ^= mul(c, xp)
			}
			shares[i].Y[b] = y
		}
	}
	return shares, nil
}

// Combine rebuilds the secret from exactly the shares given. It cannot know
// k: with fewer than k shares it returns a wrong value, not an error, so the
// caller must authenticate the result (our callers open an AES-GCM blob).
func Combine(shares []Share) ([]byte, error) {
	if len(shares) == 0 {
		return nil, ErrNoShares
	}
	seen := map[byte]bool{}
	for _, s := range shares {
		if s.X == 0 || seen[s.X] || len(s.Y) == 0 || len(s.Y) != len(shares[0].Y) {
			return nil, ErrShares
		}
		seen[s.X] = true
	}
	out := make([]byte, len(shares[0].Y))
	for b := range out {
		var acc byte
		for i, si := range shares {
			num, den := byte(1), byte(1)
			for j, sj := range shares {
				if i != j {
					num = mul(num, sj.X)
					den = mul(den, si.X^sj.X)
				}
			}
			acc ^= mul(si.Y[b], mul(num, inv(den)))
		}
		out[b] = acc
	}
	return out, nil
}
