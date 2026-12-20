package statemac

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
)

// Canonical returns the compact JSON of v (a pointer to a struct) after
// one decode round trip, so the bytes a writer MACs are the bytes a
// reader rebuilds from the file it loads.
func Canonical(v any) ([]byte, error) {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return nil, errors.New("statemac: canonical needs a non-nil pointer")
	}
	first, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	cp := reflect.New(rv.Elem().Type())
	if err := json.Unmarshal(first, cp.Interface()); err != nil {
		return nil, err
	}
	return json.Marshal(cp.Interface())
}

// SealJSON sets *mac to the MAC of v under label. v is a pointer to the
// struct that holds mac; the MAC covers v with *mac empty. See Seal for
// when it asks Touch ID and when it leaves *mac empty.
func (k *Keyring) SealJSON(ctx context.Context, label string, v any, mac *string, reason string) error {
	*mac = ""
	data, err := Canonical(v)
	if err != nil {
		return err
	}
	sum, err := k.Seal(ctx, label, data, reason)
	if err != nil {
		return err
	}
	*mac = sum
	return nil
}

// VerifyJSON checks *mac against v under label, as Verify does. *mac is
// left as it was.
func (k *Keyring) VerifyJSON(vault, file, label string, v any, mac *string) error {
	got := *mac
	*mac = ""
	data, err := Canonical(v)
	*mac = got
	if err != nil {
		return k.Refuse(vault, file, err)
	}
	return k.Verify(vault, file, label, data, got)
}

// CheckJSON is VerifyJSON without reporting: nil, ErrNoKey, ErrMissing
// or ErrMismatch.
func (k *Keyring) CheckJSON(label string, v any, mac *string) error {
	got := *mac
	*mac = ""
	data, err := Canonical(v)
	*mac = got
	if err != nil {
		return ErrMismatch
	}
	return k.Check(label, data, got)
}
