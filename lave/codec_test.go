package lave

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"os"
	"testing"
)

func loadForms(t testing.TB) []*Form {
	data, err := os.ReadFile("testdata/forms.json")
	if err != nil {
		t.Fatal(err)
	}
	var raw []json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	var out []*Form
	for _, r := range raw {
		f, err := ParseForm(r)
		if err != nil {
			t.Fatalf("форма не разобрана: %v", err)
		}
		out = append(out, f)
	}
	return out
}

func wgPacket(typ byte, n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	b[0], b[1], b[2], b[3] = typ, 0, 0, 0
	if typ == 1 || typ == 2 {
		clear(b[n-16:]) // mac2 без cookie — нули
	}
	return b
}

func TestRoundTrip(t *testing.T) {
	var seed [32]byte
	for _, f := range loadForms(t) {
		for _, up := range []bool{true, false} {
			enc, dec := NewCodec(f, up, seed), NewCodec(f, !up, seed)
			dst := make([]byte, 2048)
			var cases [][]byte
			cases = append(cases, wgPacket(1, 148), wgPacket(2, 92), wgPacket(3, 64), wgPacket(4, 32))
			for n := 33; n <= 32+1360; n += 37 {
				cases = append(cases, wgPacket(4, n))
			}
			cases = append(cases, wgPacket(4, 32+1360))
			for _, wg := range cases {
				out := enc.Encode(dst, wg)
				if len(out) > f.Cap {
					t.Fatalf("форма %d: пакет %d байт длиннее потолка %d (wg %d)", f.ID, len(out), f.Cap, len(wg))
				}
				if !dec.Match(out) {
					t.Fatalf("форма %d: пакет не начинается с постоянных байт формы", f.ID)
				}
				got := dec.Decode(append([]byte(nil), out...))
				if !bytes.Equal(got, wg) {
					t.Fatalf("форма %d up=%v: пакет WireGuard %d байт (тип %d) не восстановился", f.ID, up, len(wg), wg[0])
				}
			}
			for _, size := range []int{1, 14, 30, 48, 60, 200, 1000, 1420} {
				d := enc.Dummy(dst, size)
				if len(d) != size {
					t.Fatalf("пустышка %d вместо %d", len(d), size)
				}
				if got := dec.Decode(append([]byte(nil), d...)); got != nil {
					t.Fatalf("форма %d: пустышка %d байт принята за настоящий пакет", f.ID, size)
				}
			}
		}
	}
}

// Чужая форма и случайный мусор не должны проходить как настоящий пакет чаще, чем случайно.
func TestForeign(t *testing.T) {
	var seed [32]byte
	fs := loadForms(t)
	a, b := NewCodec(fs[0], true, seed), NewCodec(fs[1], false, seed)
	dst, pass := make([]byte, 2048), 0
	for i := 0; i < 2000; i++ {
		out := a.Encode(dst, wgPacket(4, 200))
		if b.Decode(append([]byte(nil), out...)) != nil {
			pass++
		}
	}
	if pass > 2 {
		t.Fatalf("пакеты чужой формы прошли разбор %d раз из 2000", pass)
	}
}

func BenchmarkEncode(b *testing.B) {
	var seed [32]byte
	f := loadForms(b)[3]
	c, dst, wg := NewCodec(f, true, seed), make([]byte, 2048), wgPacket(4, 1392)
	b.SetBytes(1392)
	for i := 0; i < b.N; i++ {
		c.Encode(dst, wg)
	}
}

func BenchmarkDecode(b *testing.B) {
	var seed [32]byte
	f := loadForms(b)[3]
	c, d := NewCodec(f, true, seed), NewCodec(f, false, seed)
	dst, wg := make([]byte, 2048), wgPacket(4, 1392)
	out := append([]byte(nil), c.Encode(dst, wg)...)
	buf := make([]byte, len(out))
	b.SetBytes(1392)
	for i := 0; i < b.N; i++ {
		copy(buf, out)
		d.Decode(buf)
	}
}
