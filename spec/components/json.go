package components

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
)

// kind is the JSON type of a value. Null is its own kind so a present null
// is distinct from a missing key, matching JavaScript's null versus undefined.
type kind uint8

const (
	kindNull kind = iota
	kindBool
	kindNum
	kindStr
	kindArr
	kindObj
)

// value is one JSON value. Object keys are stored in JavaScript Object.keys
// order: array-index keys first, then every other key in source order. The
// unknown-prop walk, the table cell walk, and the node key all use that order.
type value struct {
	k    kind
	b    bool
	n    float64
	s    string
	arr  []value
	keys []string
	obj  map[string]value
}

func (v value) has(key string) bool {
	if v.k != kindObj {
		return false
	}
	_, ok := v.obj[key]
	return ok
}

func (v value) get(key string) value {
	return v.obj[key]
}

// parseJSON decodes one JSON value. Duplicate object keys keep the first
// position and the last value, matching JSON.parse, and keys are then
// ordered the way Object.keys orders them. Numbers that overflow float64
// become ±Inf so later type checks can refuse them the way Number.isFinite
// does after JSON.parse.
func parseJSON(data []byte) (value, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := decodeValue(dec, 0)
	if err != nil {
		return value{}, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return value{}, fmt.Errorf("trailing JSON value")
		}
		return value{}, err
	}
	return v, nil
}

func decodeValue(dec *json.Decoder, depth int) (value, error) {
	tok, err := dec.Token()
	if err != nil {
		return value{}, err
	}
	return valueFromToken(dec, tok, depth)
}

func decodeNumber(n json.Number) (value, error) {
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil {
		// Overflow becomes ±Inf. JSON.parse yields Infinity and the lab
		// validator then refuses it with "expected number" or the level check.
		if ne, ok := err.(*strconv.NumError); ok && ne.Err == strconv.ErrRange {
			sign := 1.0
			if strings.HasPrefix(string(n), "-") {
				sign = -1
			}
			return value{k: kindNum, n: math.Inf(int(sign))}, nil
		}
		return value{}, err
	}
	return value{k: kindNum, n: f}, nil
}

func decodeObject(dec *json.Decoder, depth int) (value, error) {
	if err := checkNesting(depth); err != nil {
		return value{}, err
	}
	v := value{k: kindObj, obj: map[string]value{}}
	for {
		tok, err := dec.Token()
		if err != nil {
			return value{}, err
		}
		if d, ok := tok.(json.Delim); ok && d == '}' {
			reorderKeys(v.keys)
			return v, nil
		}
		key, ok := tok.(string)
		if !ok {
			return value{}, fmt.Errorf("expected object key")
		}
		child, err := decodeValue(dec, depth)
		if err != nil {
			return value{}, err
		}
		if _, exists := v.obj[key]; !exists {
			v.keys = append(v.keys, key)
		}
		v.obj[key] = child
	}
}

func decodeArray(dec *json.Decoder, depth int) (value, error) {
	if err := checkNesting(depth); err != nil {
		return value{}, err
	}
	v := value{k: kindArr}
	for {
		tok, err := dec.Token()
		if err != nil {
			return value{}, err
		}
		if d, ok := tok.(json.Delim); ok && d == ']' {
			return v, nil
		}
		// Token has already consumed this element's first token.
		child, err := valueFromToken(dec, tok, depth)
		if err != nil {
			return value{}, err
		}
		v.arr = append(v.arr, child)
	}
}

// checkNesting refuses a container deeper than MaxJSONNesting. depth is the
// level of the container being entered, with the outermost container at 1.
func checkNesting(depth int) error {
	if depth > MaxJSONNesting {
		return fmt.Errorf("nesting deeper than %d", MaxJSONNesting)
	}
	return nil
}

// valueFromToken decodes a value whose first token was already read.
// depth is the nesting of the container that holds this value, or 0 at the
// top level. A nested array or object is one level deeper.
func valueFromToken(dec *json.Decoder, tok json.Token, depth int) (value, error) {
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			return decodeObject(dec, depth+1)
		case '[':
			return decodeArray(dec, depth+1)
		default:
			return value{}, fmt.Errorf("unexpected %s", t)
		}
	case string:
		return value{k: kindStr, s: t}, nil
	case bool:
		return value{k: kindBool, b: t}, nil
	case json.Number:
		return decodeNumber(t)
	case nil:
		return value{k: kindNull}, nil
	default:
		return value{}, fmt.Errorf("unexpected JSON token %T", tok)
	}
}

// maxArrayIndex is 2^32-2, the greatest array index in Object.keys order.
// 2^32-1 is not an array index.
const maxArrayIndex uint64 = 1<<32 - 2

// arrayIndex reports whether key is an array index: the canonical decimal
// spelling of an integer in 0..2^32-2. "0" is an index. "01", "1.0", "1e2",
// "+1", "4294967295", and "4294967296" are not.
func arrayIndex(key string) (uint32, bool) {
	if key == "" || (len(key) > 1 && key[0] == '0') {
		return 0, false
	}
	var n uint64
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + uint64(c-'0')
		if n > maxArrayIndex {
			return 0, false
		}
	}
	return uint32(n), true
}

// reorderKeys puts keys into JavaScript Object.keys order. Array indexes
// come first, ascending numerically. Other keys stay in source order: the
// sort is stable and treats those keys as equal.
func reorderKeys(keys []string) {
	sort.SliceStable(keys, func(i, j int) bool {
		a, aOK := arrayIndex(keys[i])
		b, bOK := arrayIndex(keys[j])
		if aOK && bOK {
			return a < b
		}
		if aOK != bOK {
			return aOK
		}
		return false
	})
}
