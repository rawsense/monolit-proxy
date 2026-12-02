package lave

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"math"
	"math/rand/v2"
	"time"
)

// Kind — вид пакета для правила размеров.
type Kind int

const (
	KindData Kind = iota
	KindHandshake
)

// Codec собирает и разбирает пакеты одной формы в одну сторону разговора. Не потокобезопасен: вызывающий держит замок.
type Codec struct {
	form  *Form
	up    bool // true — мы клиент: шлём вверх, принимаем вниз
	block cipher.Block
	rng   *rand.Rand
	sent  uint64 // сколько пакетов отправлено (счётчик для шапки)
	seen  int    // сколько пакетов прошло в потоке в обе стороны (для правила первых пакетов)
	start time.Time
	now   func() time.Time

	scratch [2048]byte
	sizes   [8]int
}

// SetClock подменяет часы (для прокрутки записей без ожидания).
func (c *Codec) SetClock(now func() time.Time) { c.now = now; c.start = now() }

// NewCodec создаёт сборщик для формы. up — сторона клиента.
func NewCodec(f *Form, up bool, seed [32]byte) *Codec {
	b, _ := aes.NewCipher(f.key[:])
	c := &Codec{form: f, up: up, block: b, rng: rand.New(rand.NewChaCha8(seed)), now: time.Now}
	c.start = c.now()
	return c
}

// Form возвращает форму сборщика.
func (c *Codec) Form() *Form { return c.form }

// Reset начинает новый поток: счётчики первых пакетов и шапки с начала.
func (c *Codec) Reset() { c.sent, c.seen, c.start = 0, 0, c.now() }

// mask — ключевой поток скрытия: два блока AES от образца (16 байт пакета). tweak разводит два применения.
func (c *Codec) mask(sample []byte, out *[32]byte, tweak byte) {
	var in [16]byte
	for i := 0; i < 2; i++ {
		copy(in[:], sample)
		in[15] ^= byte(i)
		in[14] ^= tweak
		c.block.Encrypt(out[16*i:], in[:])
	}
}

func (c *Codec) fill(b []byte) {
	for len(b) >= 8 {
		binary.LittleEndian.PutUint64(b, c.rng.Uint64())
		b = b[8:]
	}
	if len(b) > 0 {
		var t [8]byte
		binary.LittleEndian.PutUint64(t[:], c.rng.Uint64())
		copy(b, t[:])
	}
}

func putN(b []byte, w int, x uint64, le bool) {
	for i := 0; i < w; i++ {
		v := byte(x >> (8 * uint(i)))
		if le {
			b[i] = v
		} else {
			b[w-1-i] = v
		}
	}
}

// header пишет шапку пакета длиной outer в b (длина b может быть меньше шапки — тогда она обрезается).
func (c *Codec) header(b []byte, outer int) {
	var h [64]byte
	o := 0
	f := c.form
	for i := range f.Hdr {
		fd := &f.Hdr[i]
		switch fd.K {
		case "const":
			if c.up {
				o += copy(h[o:], fd.U)
			} else {
				o += copy(h[o:], fd.V)
			}
		case "zero":
			o += fd.N
		case "ctr":
			st := fd.Start
			if c.up {
				st = fd.StartUp
			}
			putN(h[o:], fd.W, st+c.sent*uint64(fd.Step), fd.LE)
			o += fd.W
		case "ts":
			putN(h[o:], fd.W, fd.Start+uint64(c.now().Sub(c.start).Seconds()*fd.Rate), fd.LE)
			o += fd.W
		case "flag":
			v := fd.Vals[0]
			if c.rng.Float64() >= fd.Skew {
				v = fd.Vals[c.rng.IntN(len(fd.Vals))]
			}
			h[o] = byte(v)
			o++
		case "len":
			x := outer - fd.Bias
			if x < 0 {
				x = 0
			}
			putN(h[o:], 2, uint64(x), fd.LE)
			o += 2
		default: // mask
			m := byte(1<<uint(fd.Bits)) - 1
			h[o] = (byte(fd.Base) &^ m) | (byte(c.rng.Uint32()) & m)
			o++
		}
	}
	copy(b, h[:o])
	c.sent++
}

// TargetLen — размер пакета на проводе по правилам формы. raw = H + мета + длина пакета WireGuard (с добивкой рукопожатия).
// То же правило в модели стенда (lave8.mjs, targetLen).
func (c *Codec) TargetLen(raw int, kind Kind) int {
	f := c.form
	if raw >= f.Cap {
		return raw
	}
	x := raw
	if kind == KindData {
		s := &f.Size.Down
		if c.up {
			s = &f.Size.Up
		}
		switch s.Pol {
		case "steps":
			x = f.Cap
			for _, v := range s.Steps {
				if v >= raw {
					x = v
					break
				}
			}
		case "block":
			off := s.Off % s.Block
			x = (raw-off+s.Block-1)/s.Block*s.Block + off
		case "cell":
			if raw <= s.Cell {
				x = s.Cell
			}
		case "jitter":
			x = raw + c.rng.IntN(s.Jit+1)
		case "modes":
			if raw <= s.Below && c.rng.Float64() >= s.Keep && len(s.Modes) > 0 {
				m := s.Modes[c.rng.IntN(len(s.Modes))]
				if t := int(math.Round(m.C * math.Exp(c.rng.NormFloat64()*m.S))); t > raw {
					x = t
				}
			}
		}
		if x > f.Cap {
			x = raw
		}
	}
	if f.Open != nil && c.seen < f.Open.N {
		for _, v := range f.Open.Sizes {
			if v >= x && v <= f.Cap {
				x = v
				break
			}
		}
	} else if kind == KindData && f.Top != nil && x >= f.Top.From && c.rng.Float64() < f.Top.P {
		x = f.Cap
	}
	return x
}

// Encode собирает пакет на проводе из пакета WireGuard. dst должен вмещать Cap байт. Возвращает срез dst.
//
//	[шапка H][мета 3, скрыта][вставка P1 с фактурой][пакет WireGuard, первые 16 байт скрыты][добивка P2, шум]
func (c *Codec) Encode(dst, wg []byte) []byte {
	f := c.form
	h := f.h
	base := h + MetaLen + len(wg)
	if len(wg) < wgMin || base > len(dst) {
		return nil
	}
	kind, pre, hs := KindData, 0, false
	if wg[1] == 0 && wg[2] == 0 && wg[3] == 0 {
		switch {
		case wg[0] == 1 && len(wg) == wgInit:
			kind, hs, pre = KindHandshake, true, f.Hs.InitPad+c.rng.IntN(f.Hs.PadJit+1)
		case wg[0] == 2 && len(wg) == wgResp:
			kind, hs, pre = KindHandshake, true, f.Hs.RespPad+c.rng.IntN(f.Hs.PadJit+1)
		case wg[0] == 3:
			kind = KindHandshake
		}
	}
	pre = min(pre, 0x7ff, max(0, min(f.Cap, len(dst))-base))
	raw := base + pre
	n := min(c.TargetLen(raw, kind), raw+0x7ff, len(dst))
	out := dst[:n]
	off := h + MetaLen + pre
	body := out[off : off+len(wg)]
	copy(body, wg)
	if pre > 0 {
		c.fill(out[h+MetaLen : off])
		f.Tex.apply(out[h+MetaLen : off])
	}
	c.fill(out[off+len(wg):])
	var m [32]byte
	if hs { // mac2 без cookie — 16 нулей; скрываем отдельным ключевым потоком от середины пакета
		c.mask(body[16:32], &m, 1)
		tail := body[len(wg)-16:]
		for i := range tail {
			tail[i] ^= m[i]
		}
	}
	c.mask(out[n-16:], &m, 0)
	meta := uint32(pre) | uint32(n-raw)<<11 | (c.rng.Uint32()&3)<<22
	out[h], out[h+1], out[h+2] = byte(meta)^m[0], byte(meta>>8)^m[1], byte(meta>>16)^m[2]
	for i := 0; i < 16; i++ {
		body[i] ^= m[3+i]
	}
	c.header(out, n)
	c.seen++
	return out
}

// Dummy собирает пустышку заданного размера: шапка и тело с фактурой формы. Приёмник отбросит её как не прошедшую разбор.
func (c *Codec) Dummy(dst []byte, size int) []byte {
	f := c.form
	size = max(1, min(size, f.Cap, len(dst)))
	out := dst[:size]
	c.fill(out)
	if size > f.h {
		f.Tex.apply(out[f.h:])
	}
	c.header(out, size)
	c.seen++
	return out
}

// Match сообщает, начинается ли пакет с постоянных байт формы для входящего направления.
func (c *Codec) Match(pkt []byte) bool {
	k := c.form.Const(!c.up)
	if len(pkt) < len(k) {
		return false
	}
	for i := range k {
		if pkt[i] != k[i] {
			return false
		}
	}
	return true
}

// Decode разбирает пакет с провода на месте и возвращает пакет WireGuard (срез pkt) или nil, если это пустышка или мусор.
func (c *Codec) Decode(pkt []byte) []byte {
	f := c.form
	c.seen++
	n := len(pkt)
	if n < f.h+MinReal {
		return nil
	}
	var m [32]byte
	c.mask(pkt[n-16:], &m, 0)
	meta := uint32(pkt[f.h]^m[0]) | uint32(pkt[f.h+1]^m[1])<<8 | uint32(pkt[f.h+2]^m[2])<<16
	off, end := f.h+MetaLen+int(meta&0x7ff), n-int(meta>>11&0x7ff)
	if end-off < wgMin {
		return nil
	}
	wg := pkt[off:end]
	if b := wg[0] ^ m[3]; b < 1 || b > 4 || wg[1] != m[4] || wg[2] != m[5] || wg[3] != m[6] {
		return nil // пустышка или чужой пакет: до изменения буфера
	}
	for i := 0; i < 16; i++ {
		wg[i] ^= m[3+i]
	}
	if (wg[0] == 1 && len(wg) == wgInit) || (wg[0] == 2 && len(wg) == wgResp) {
		c.mask(wg[16:32], &m, 1)
		tail := wg[len(wg)-16:]
		for i := range tail {
			tail[i] ^= m[i]
		}
	}
	return wg
}

// JunkSize — размер пустышки вокруг рукопожатия.
func (c *Codec) JunkSize() int {
	hs := &c.form.Hs
	n := hs.Junk[0] + c.rng.IntN(hs.Junk[1]-hs.Junk[0]+1)
	if c.rng.Float64() < hs.Big {
		n += hs.BigRange[0] + c.rng.IntN(hs.BigRange[1]-hs.BigRange[0]+1)
	}
	return n
}

// SmallAfter — сколько мелких пустышек и каких размеров отправить после пакета данных.
// sameDir: пакет данных шёл в нашу сторону отправки (мы его отправили), иначе мы его получили.
func (c *Codec) SmallAfter(sameDir bool, sizes []int) []int {
	f := c.form
	sizes = sizes[:0]
	if f.Small == nil {
		return sizes
	}
	m := f.Small.Down
	if c.up {
		m = f.Small.Up
	}
	if m == nil || len(m.Sizes) == 0 {
		return sizes
	}
	p := m.Rate / (1 + m.Rate) * 1.33
	if !sameDir {
		p *= 0.5
	}
	for i := 0; i < 6 && c.rng.Float64() < p; i++ {
		sizes = append(sizes, m.Sizes[c.rng.IntN(len(m.Sizes))])
	}
	return sizes
}
