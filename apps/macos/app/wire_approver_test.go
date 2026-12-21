package main

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"strings"
	"testing"
)

// The app hands every approval route the engine's approver, which asks the
// installation's unlock rule. Raw Touch ID (biometric.New) goes only to the
// sealer, whose Secure Enclave key needs Touch ID itself, and to the engine
// as its approver before the move to the rule format. A route given the raw
// approver would let Touch ID alone approve what the rule guards.
func TestApprovalRoutesUseTheEngineApprover(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "wire.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	src := func(n ast.Node) string {
		var b strings.Builder
		_ = printer.Fprint(&b, fset, n)
		return b.String()
	}
	found := map[string]string{}
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			if name := src(x.Fun); name == "NewMCPEngine" && len(x.Args) == 2 {
				found["NewMCPEngine"] = src(x.Args[1])
			}
		case *ast.CompositeLit:
			typ := src(x.Type)
			if typ != "mcp.PairingsConfig" && typ != "Handler" {
				return true
			}
			for _, e := range x.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok && src(kv.Key) == "Approver" {
					found[typ] = src(kv.Value)
				}
			}
		}
		return true
	})
	for _, route := range []string{"NewMCPEngine", "mcp.PairingsConfig", "Handler"} {
		got, ok := found[route]
		if !ok {
			t.Errorf("%s: no approver found in wire.go", route)
			continue
		}
		if got != "eng.Approver()" {
			t.Errorf("%s gets %s, want eng.Approver()", route, got)
		}
	}
}
