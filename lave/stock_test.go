package lave

import (
	"bytes"
	"os"
	"testing"
)

// Запас, собранный фабрикой (factory/factory.mjs), читается движком, все формы различимы сервером и работают.
func TestFactoryStock(t *testing.T) {
	data, err := os.ReadFile("testdata/stock.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParseStock(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Forms) != 16 || len(s.Dist) != 16 {
		t.Fatalf("в запасе %d форм и таблица на %d", len(s.Forms), len(s.Dist))
	}
	ix := NewIndex()
	if err := ix.Add("человек", s); err != nil {
		t.Fatalf("сервер не различит формы запаса: %v", err)
	}
	var seed [32]byte
	dst := make([]byte, 2048)
	for i, f := range s.Forms {
		c, d := NewCodec(f, true, seed), NewCodec(f, false, seed)
		for _, wg := range [][]byte{wgPacket(1, 148), wgPacket(2, 92), wgPacket(4, 33), wgPacket(4, 700), wgPacket(4, 33+1360)} {
			out := c.Encode(dst, wg)
			if o, ok := ix.Match(out); !ok || o.Form != f {
				t.Fatalf("форма %d запаса не узнана сервером", i)
			}
			if got := d.Decode(append([]byte(nil), out...)); !bytes.Equal(got, wg) {
				t.Fatalf("форма %d запаса: пакет не восстановился", i)
			}
		}
	}
	w := NewSwitcher(s)
	if w.Fail() == 0 {
		t.Fatal("переключатель не ушёл с молчащей формы")
	}
}
