package lave

import "testing"

func stockN(t *testing.T, n int) *Stock {
	fs := loadForms(t)[:n]
	s := &Stock{V: 1, Forms: fs}
	s.Dist = make([][]uint8, n)
	for i := range s.Dist {
		s.Dist[i] = make([]uint8, n)
		for j := range s.Dist[i] {
			d := i - j
			if d < 0 {
				d = -d
			}
			s.Dist[i][j] = uint8(d * 10)
		}
	}
	return s
}

// Форма замолчала, другая ответила сразу — замечание; второе замечание — форма сгорела.
func TestSwitchBurn(t *testing.T) {
	w := NewSwitcher(stockN(t, 6))
	a := w.Current()
	b := w.Fail()
	if b == a {
		t.Fatal("после молчания форма не сменилась")
	}
	if b != 5 {
		t.Fatalf("выбрана форма %d, ждали самую далёкую от молчавшей (5)", b)
	}
	w.Success()
	if w.Burned(a) {
		t.Fatal("форма сгорела после одного замечания")
	}
	// снова оказались на a (например, после перезапуска) и снова молчание
	w.cur = a
	w.Fail()
	w.Success()
	if !w.Burned(a) {
		t.Fatal("после второго замечания форма не помечена сгоревшей")
	}
	for i := 0; i < 20; i++ {
		if w.Fail() == a {
			t.Fatal("сгоревшая форма выбрана снова")
		}
	}
}

// Молчат все подряд — беда адреса: никто не помечается.
func TestSwitchAddressDown(t *testing.T) {
	w := NewSwitcher(stockN(t, 6))
	seen := map[int]bool{}
	for i := 0; i < 30; i++ {
		seen[w.Fail()] = true
	}
	if len(seen) < 6 {
		t.Fatalf("при молчании адреса перебраны не все формы: %d из 6", len(seen))
	}
	w.Success()
	for i := 0; i < 6; i++ {
		if w.Burned(i) {
			t.Fatalf("форма %d сгорела, хотя молчал адрес", i)
		}
	}
}

// Запас кончился — замечания снимаются, клиент не остаётся без форм.
func TestSwitchExhausted(t *testing.T) {
	w := NewSwitcher(stockN(t, 3))
	for round := 0; round < 12 && !w.Exhausted; round++ {
		w.Fail()
		w.Success()
	}
	if !w.Exhausted {
		t.Fatal("запас из трёх форм не кончился за 12 блокировок")
	}
	if w.alive() < 2 {
		t.Fatal("после исчерпания запаса не осталось форм для перебора")
	}
}

func TestSwitchState(t *testing.T) {
	s := stockN(t, 5)
	w := NewSwitcher(s)
	w.Fail()
	w.Success()
	v := NewSwitcher(s)
	v.Restore(w.State())
	if v.Current() != w.Current() || v.strike[0] != w.strike[0] {
		t.Fatal("состояние переключателя не восстановилось")
	}
}

func TestIndex(t *testing.T) {
	s := stockN(t, 40)
	ix := NewIndex()
	if err := ix.Add("вася", s); err != nil {
		t.Skipf("в наборе тестовых форм совпали начала пакетов: %v", err)
	}
	var seed [32]byte
	dst := make([]byte, 2048)
	for i, f := range s.Forms {
		pkt := NewCodec(f, true, seed).Encode(dst, wgPacket(4, 100))
		o, ok := ix.Match(pkt)
		if !ok || o.Form != f || o.Owner != "вася" {
			t.Fatalf("форма %d не найдена по началу пакета", i)
		}
	}
	ix.Remove("вася")
	if _, ok := ix.Match(NewCodec(s.Forms[0], true, seed).Encode(dst, wgPacket(4, 100))); ok {
		t.Fatal("форма найдена после удаления владельца")
	}
}
