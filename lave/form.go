// Package lave — слой формы поверх WireGuard/AmneziaWG: по описанию формы собирает и разбирает пакет на проводе.
// Описание формы приходит данными (JSON из подписки), пакет ничего не знает о том, как формы получаются.
//
// Пакет на проводе: [шапка H][мета 3, скрыта][вставка P1 с фактурой][пакет WireGuard, первые 16 байт скрыты][добивка P2]
package lave

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	Cap     = 1420 // потолок размера пакета на проводе по умолчанию
	MetaLen = 3
	wgInit  = 148
	wgResp  = 92
	wgMin   = 32
	// MinReal — самый короткий настоящий пакет после шапки: мета и 32 байта WireGuard.
	MinReal = MetaLen + wgMin
)

// Field — одно поле шапки. Первое поле формы всегда const.
type Field struct {
	K       string  `json:"k"`
	V       []byte  `json:"-"` // const: байты в сторону клиента (шлёт сервер)
	U       []byte  `json:"-"` // const: байты в сторону сервера (шлёт клиент)
	RawV    []int   `json:"v,omitempty"`
	RawU    []int   `json:"u,omitempty"`
	N       int     `json:"n,omitempty"`
	W       int     `json:"w,omitempty"`
	LE      bool    `json:"le,omitempty"`
	Step    int     `json:"step,omitempty"`
	Start   uint64  `json:"start,omitempty"`
	StartUp uint64  `json:"startUp,omitempty"`
	Rate    float64 `json:"rate,omitempty"`
	Vals    []int   `json:"vals,omitempty"`
	Skew    float64 `json:"skew,omitempty"`
	Bias    int     `json:"bias,omitempty"`
	Base    int     `json:"base,omitempty"`
	Bits    int     `json:"bits,omitempty"`
}

func (f *Field) size() int {
	switch f.K {
	case "const":
		return len(f.V)
	case "zero":
		return f.N
	case "ctr", "ts":
		return f.W
	case "len":
		return 2
	default: // flag, mask
		return 1
	}
}

type Mode struct {
	C float64 `json:"c"`
	S float64 `json:"s"`
}

// SizePolicy — политика размеров одной стороны.
type SizePolicy struct {
	Pol   string  `json:"pol"`
	Steps []int   `json:"steps,omitempty"`
	Block int     `json:"block,omitempty"`
	Off   int     `json:"off,omitempty"`
	Jit   int     `json:"jit,omitempty"`
	Modes []Mode  `json:"modes,omitempty"`
	Keep  float64 `json:"keep,omitempty"`
	Below int     `json:"below,omitempty"`
	Cell  int     `json:"cell,omitempty"`
}

// Tex — фактура тела пустышек и вставки рукопожатия.
type Tex struct {
	Style string  `json:"style"`
	Abc   []int   `json:"abc,omitempty"`
	Types []int   `json:"types,omitempty"`
	MaxL  int     `json:"maxL,omitempty"`
	Zeros float64 `json:"zeros,omitempty"`
	abc   []byte
	types []byte
}

// apply превращает случайные байты b в фактуру. То же правило в модели стенда (lave8.mjs, texture).
func (t *Tex) apply(b []byte) {
	n := len(b)
	switch t.Style {
	case "alpha":
		for i := range b {
			b[i] = t.abc[int(b[i])%len(t.abc)]
		}
	case "tlv":
		for o := 0; o+2 < n; {
			l := 1 + int(b[o+1])%t.MaxL
			b[o] = t.types[int(b[o])%len(t.types)]
			b[o+1] = byte(l)
			o += 2 + l
		}
	case "sparse":
		z := int(t.Zeros * 256)
		for o := 0; o < n; {
			run := 1 + int(b[o])%12
			if int(b[o]) < z {
				clear(b[o:min(n, o+run)])
			}
			o += run
		}
	}
}

type Small struct {
	Rate  float64 `json:"rate"`
	Sizes []int   `json:"sizes"`
}

type Form struct {
	V   int     `json:"v"`
	ID  uint32  `json:"id"`
	Cap int     `json:"cap"`
	Key string  `json:"key"`
	Hdr []Field `json:"hdr"`
	Tex Tex     `json:"tex"`
	Hs  struct {
		Hello    int      `json:"hello"`
		Rounds   [][2]int `json:"rounds"`
		Before   int      `json:"before"`
		After    int      `json:"after"`
		Server   int      `json:"server"`
		Junk     [2]int   `json:"junk"`
		Big      float64  `json:"big"`
		BigRange [2]int   `json:"bigRange"`
		InitPad  int      `json:"initPad"`
		RespPad  int      `json:"respPad"`
		PadJit   int      `json:"padJit"`
	} `json:"hs"`
	Size struct {
		Up   SizePolicy `json:"up"`
		Down SizePolicy `json:"down"`
	} `json:"size"`
	Top *struct {
		From int     `json:"from"`
		P    float64 `json:"p"`
	} `json:"top"`
	Small *struct {
		Up   *Small `json:"up"`
		Down *Small `json:"down"`
	} `json:"small"`
	Open *struct {
		N     int   `json:"n"`
		Sizes []int `json:"sizes"`
	} `json:"open"`

	h   int      // длина шапки
	key [32]byte // ключ скрытия
}

// H — длина шапки формы.
func (f *Form) H() int { return f.h }

// ParseForm читает и проверяет одну форму.
func ParseForm(data []byte) (*Form, error) {
	f := new(Form)
	if err := json.Unmarshal(data, f); err != nil {
		return nil, err
	}
	return f, f.init()
}

func toBytes(a []int) ([]byte, error) {
	b := make([]byte, len(a))
	for i, x := range a {
		if x < 0 || x > 255 {
			return nil, errors.New("байт вне диапазона")
		}
		b[i] = byte(x)
	}
	return b, nil
}

func (f *Form) init() error {
	if f.V != 1 {
		return fmt.Errorf("lave: неизвестная версия формы %d", f.V)
	}
	if f.Cap == 0 {
		f.Cap = Cap
	}
	k, err := hex.DecodeString(f.Key)
	if err != nil || len(k) != 32 {
		return errors.New("lave: ключ формы должен быть 32 байта в hex")
	}
	copy(f.key[:], k)
	if len(f.Hdr) == 0 || f.Hdr[0].K != "const" {
		return errors.New("lave: первое поле шапки должно быть const")
	}
	f.h = 0
	for i := range f.Hdr {
		fd := &f.Hdr[i]
		switch fd.K {
		case "const":
			if fd.V, err = toBytes(fd.RawV); err != nil {
				return err
			}
			if fd.U, err = toBytes(fd.RawU); err != nil {
				return err
			}
			if len(fd.V) == 0 || len(fd.V) != len(fd.U) {
				return errors.New("lave: const: v и u должны быть одной ненулевой длины")
			}
		case "zero":
			if fd.N < 1 {
				return errors.New("lave: zero: n")
			}
		case "ctr", "ts":
			if fd.W < 1 || fd.W > 8 {
				return errors.New("lave: ширина поля 1..8")
			}
		case "flag":
			if len(fd.Vals) == 0 {
				return errors.New("lave: flag без значений")
			}
		case "len", "mask":
		default:
			return fmt.Errorf("lave: неизвестное поле %q", fd.K)
		}
		f.h += fd.size()
	}
	switch f.Tex.Style {
	case "", "noise", "sparse":
	case "alpha":
		if f.Tex.abc, err = toBytes(f.Tex.Abc); err != nil || len(f.Tex.abc) == 0 {
			return errors.New("lave: фактура alpha без набора байт")
		}
	case "tlv":
		if f.Tex.types, err = toBytes(f.Tex.Types); err != nil || len(f.Tex.types) == 0 || f.Tex.MaxL < 1 {
			return errors.New("lave: фактура tlv без типов или длины")
		}
	default:
		return fmt.Errorf("lave: неизвестная фактура %q", f.Tex.Style)
	}
	if len(f.Hdr[0].V) < 2 {
		return errors.New("lave: постоянное начало короче двух байт")
	}
	if f.h+MinReal+wgInit-wgMin > f.Cap {
		return errors.New("lave: шапка не оставляет места рукопожатию")
	}
	return nil
}

// Const — постоянное начало пакета в заданную сторону (up — от клиента).
func (f *Form) Const(up bool) []byte {
	if up {
		return f.Hdr[0].U
	}
	return f.Hdr[0].V
}
