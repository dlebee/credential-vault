// Package unlockchoice carries, on a request's context, the unlock method a
// person (in the app) or a paired app (over MCP) chose for that one request
// instead of the installation's primary method. It is a method id from the
// unlock settings, such as "touchid" or "fido2-2"; it never carries a
// secret. The vault manager checks it against the unlock rule.
package unlockchoice

import "context"

type key struct{}

// With returns ctx choosing method id; "" leaves the primary method.
func With(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, key{}, id)
}

// From returns the method chosen with With, or "".
func From(ctx context.Context) string {
	id, _ := ctx.Value(key{}).(string)
	return id
}
