package wasmhost

import "bytes"

const (
	valI32 byte = 0x7f
	valI64 byte = 0x7e
)

type wtype struct {
	params  []byte
	results []byte
}

type wimport struct {
	module string
	name   string
	typ    int
}

type wfunc struct {
	typ    int
	body   []byte
	export string
}

type wmod struct {
	types   []wtype
	imports []wimport
	funcs   []wfunc
	memMin  *uint32
}

func (m *wmod) typ(params, results []byte) int {
	for i, t := range m.types {
		if bytes.Equal(t.params, params) && bytes.Equal(t.results, results) {
			return i
		}
	}
	m.types = append(m.types, wtype{append([]byte(nil), params...), append([]byte(nil), results...)})
	return len(m.types) - 1
}

func (m *wmod) bytes() []byte {
	var buf []byte
	buf = append(buf, 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00)
	buf = append(buf, section(1, m.typePayload())...)
	if len(m.imports) > 0 {
		buf = append(buf, section(2, m.importPayload())...)
	}
	buf = append(buf, section(3, m.funcPayload())...)
	if m.memMin != nil {
		buf = append(buf, section(5, m.memPayload())...)
	}
	buf = append(buf, section(7, m.exportPayload())...)
	buf = append(buf, section(10, m.codePayload())...)
	return buf
}

func (m *wmod) typePayload() []byte {
	p := uleb(uint32(len(m.types)))
	for _, t := range m.types {
		p = append(p, 0x60)
		p = append(p, uleb(uint32(len(t.params)))...)
		p = append(p, t.params...)
		p = append(p, uleb(uint32(len(t.results)))...)
		p = append(p, t.results...)
	}
	return p
}

func (m *wmod) importPayload() []byte {
	p := uleb(uint32(len(m.imports)))
	for _, im := range m.imports {
		p = append(p, vecName(im.module)...)
		p = append(p, vecName(im.name)...)
		p = append(p, 0x00) // func
		p = append(p, uleb(uint32(im.typ))...)
	}
	return p
}

func (m *wmod) funcPayload() []byte {
	p := uleb(uint32(len(m.funcs)))
	for _, fn := range m.funcs {
		p = append(p, uleb(uint32(fn.typ))...)
	}
	return p
}

func (m *wmod) memPayload() []byte {
	p := uleb(1)
	p = append(p, 0x00) // min only
	p = append(p, uleb(*m.memMin)...)
	return p
}

func (m *wmod) exportPayload() []byte {
	p := uleb(uint32(len(m.funcs)))
	base := len(m.imports)
	for i, fn := range m.funcs {
		p = append(p, vecName(fn.export)...)
		p = append(p, 0x00) // func
		p = append(p, uleb(uint32(base+i))...)
	}
	return p
}

func (m *wmod) codePayload() []byte {
	p := uleb(uint32(len(m.funcs)))
	for _, fn := range m.funcs {
		body := append([]byte{0x00}, fn.body...)
		body = append(body, 0x0b)
		p = append(p, uleb(uint32(len(body)))...)
		p = append(p, body...)
	}
	return p
}

func section(id byte, payload []byte) []byte {
	out := []byte{id}
	out = append(out, uleb(uint32(len(payload)))...)
	return append(out, payload...)
}

func vecName(s string) []byte {
	out := uleb(uint32(len(s)))
	return append(out, s...)
}

func uleb(v uint32) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			out = append(out, b|0x80)
		} else {
			return append(out, b)
		}
	}
}

func sleb(v int64) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if (v == 0 && b&0x40 == 0) || (v == -1 && b&0x40 != 0) {
			return append(out, b)
		}
		out = append(out, b|0x80)
	}
}

func i32Const(v int32) []byte {
	return append([]byte{0x41}, sleb(int64(v))...)
}

func i64Const(v int64) []byte {
	return append([]byte{0x42}, sleb(v)...)
}

func callOp(idx int) []byte {
	return append([]byte{0x10}, uleb(uint32(idx))...)
}

func i32Load() []byte {
	return []byte{0x28, 0x02, 0x00}
}

func wasmWithMemory(min uint32, export string, results []byte, body []byte) []byte {
	m := &wmod{memMin: &min}
	m.funcs = []wfunc{{
		typ:    m.typ(nil, results),
		body:   body,
		export: export,
	}}
	return m.bytes()
}

func wasmStartNop(min uint32) []byte {
	return wasmWithMemory(min, "start", nil, nil)
}

func wasmTrap() []byte {
	// Load past the one page. The guest traps; the host must report it.
	return wasmWithMemory(1, "start", []byte{valI32}, append(i32Const(-16), i32Load()...))
}

func wasmBadPointers() []byte {
	m := &wmod{}
	i64toi64 := m.typ([]byte{valI64}, []byte{valI64})
	i64toi32 := m.typ([]byte{valI64}, []byte{valI32})
	noToI64 := m.typ(nil, []byte{valI64})
	noToI32 := m.typ(nil, []byte{valI32})
	m.imports = []wimport{
		{module: "extism:host/user", name: "cv", typ: i64toi64},
		{module: "extism:host/env", name: "load_u8", typ: i64toi32},
	}
	m.funcs = []wfunc{
		{typ: noToI64, export: "null", body: append(i64Const(0), callOp(0)...)},
		{typ: noToI64, export: "huge", body: append(i64Const(-1), callOp(0)...)},
		{typ: noToI32, export: "badload", body: append(i64Const(-1), callOp(1)...)},
		{typ: noToI32, export: "ok", body: i32Const(0)},
	}
	return m.bytes()
}

func wasmBlast() []byte {
	m := &wmod{}
	i64toi64 := m.typ([]byte{valI64}, []byte{valI64})
	noToI64 := m.typ(nil, []byte{valI64})
	m.imports = []wimport{
		{module: "extism:host/env", name: "alloc", typ: i64toi64},
		{module: "extism:host/user", name: "cv", typ: i64toi64},
	}
	// alloc(16) then cv(ptr). Sixteen bytes is over a tiny MaxInput.
	body := append(i64Const(16), callOp(0)...)
	body = append(body, callOp(1)...)
	m.funcs = []wfunc{{typ: noToI64, export: "blast", body: body}}
	return m.bytes()
}

func wasmHTTP() []byte {
	m := &wmod{}
	httpType := m.typ([]byte{valI64, valI64}, []byte{valI64})
	noToI64 := m.typ(nil, []byte{valI64})
	m.imports = []wimport{
		{module: "extism:host/env", name: "http_request", typ: httpType},
	}
	body := append(i64Const(0), i64Const(0)...)
	body = append(body, callOp(0)...)
	m.funcs = []wfunc{{typ: noToI64, export: "http", body: body}}
	return m.bytes()
}
