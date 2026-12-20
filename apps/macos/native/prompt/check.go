package prompt

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
)

// The backup check asks for two words of the 12, by position.
const (
	groupCount = recoveryWords
	// maxWordLen is the longest BIP-39 English word.
	maxWordLen = 8
)

func splitGroups(code []byte) ([][]byte, error) {
	words, err := recoveryFields(code)
	if err != nil {
		return nil, err
	}
	if len(words) != groupCount {
		return nil, fmt.Errorf("prompt: recovery code has %d words, want %d", len(words), groupCount)
	}
	out := make([][]byte, groupCount)
	for i, w := range words {
		out[i] = []byte(w)
	}
	return out, nil
}

// pickTwoGroups returns two different word positions, 1-based, in order.
func pickTwoGroups() (int, int, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, 0, err
	}
	// 256 is not a multiple of 12 or 11; the small bias does not matter
	// for choosing which words to ask for.
	a := int(b[0]%groupCount) + 1
	c := int(b[1]%(groupCount-1)) + 1
	if c >= a {
		c++
	}
	if a > c {
		a, c = c, a
	}
	return a, c, nil
}

// normalizeGroup lowercases a typed word and drops everything that is not
// a letter.
func normalizeGroup(in []byte) []byte {
	out := make([]byte, 0, len(in))
	for _, r := range string(in) {
		switch {
		case r >= 'a' && r <= 'z':
			out = append(out, byte(r))
		case r >= 'A' && r <= 'Z':
			out = append(out, byte(r-'A'+'a'))
		}
	}
	return out
}

// groupsMatch reports whether typedA and typedB are the words at
// positions groupA and groupB. Each word must be typed in full.
func groupsMatch(code []byte, groupA, groupB int, typedA, typedB []byte) bool {
	groups, err := splitGroups(code)
	if err != nil {
		return false
	}
	if groupA < 1 || groupA > groupCount || groupB < 1 || groupB > groupCount || groupA == groupB {
		return false
	}
	okA := wordMatch(groups[groupA-1], normalizeGroup(typedA))
	okB := wordMatch(groups[groupB-1], normalizeGroup(typedB))
	return okA && okB
}

func wordMatch(want, got []byte) bool {
	if len(got) == 0 || len(got) > maxWordLen || len(want) > maxWordLen {
		return false
	}
	same := subtle.ConstantTimeCompare(padGroup(want), padGroup(got))
	sameLen := subtle.ConstantTimeEq(int32(len(want)), int32(len(got)))
	return same&sameLen == 1
}

func padGroup(in []byte) []byte {
	out := make([]byte, maxWordLen)
	copy(out, in)
	return out
}
