package lave

import (
	"encoding/json"
	"errors"
	"sync"
)

// Stock — запас форм одного человека: то, что лежит в подписке. Dist — насколько формы непохожи друг на друга
// (чем больше, тем дальше); считает фабрика, клиент по ней выбирает следующую форму.
type Stock struct {
	V     int       `json:"v"`
	Forms []*Form   `json:"forms"`
	Dist  [][]uint8 `json:"dist,omitempty"`
}

// ParseStock читает запас из JSON.
func ParseStock(data []byte) (*Stock, error) {
	s := new(Stock)
	if err := json.Unmarshal(data, s); err != nil {
		return nil, err
	}
	if len(s.Forms) == 0 {
		return nil, errors.New("lave: в запасе нет форм")
	}
	for _, f := range s.Forms {
		if err := f.init(); err != nil {
			return nil, err
		}
	}
	if s.Dist != nil && len(s.Dist) != len(s.Forms) {
		return nil, errors.New("lave: таблица непохожести не по размеру запаса")
	}
	return s, nil
}

// Index — все формы сервера: по началу пакета от клиента находит форму и её владельца.
type Index struct {
	mu sync.RWMutex
	m  map[string][]Owned
}

// Owned — форма и чей это запас.
type Owned struct {
	Form  *Form
	Owner string
}

func NewIndex() *Index { return &Index{m: map[string][]Owned{}} }

// Add добавляет запас владельца. Возвращает ошибку, если начало пакета какой-то формы уже занято другой формой:
// сервер не смог бы их различить.
func (ix *Index) Add(owner string, s *Stock) error {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	for _, f := range s.Forms {
		k := string(f.Const(true))
		for p := 2; p <= len(k); p++ { // начало одной формы не должно быть началом другой
			if len(ix.m[k[:p]]) > 0 && p < len(k) {
				return errors.New("lave: начало пакета формы совпадает с началом другой формы")
			}
		}
		if len(ix.m[k]) > 0 {
			return errors.New("lave: начало пакета формы уже занято")
		}
	}
	for _, f := range s.Forms {
		k := string(f.Const(true))
		ix.m[k] = append(ix.m[k], Owned{f, owner})
	}
	return nil
}

// Remove убирает все формы владельца.
func (ix *Index) Remove(owner string) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	for k, a := range ix.m {
		b := a[:0]
		for _, o := range a {
			if o.Owner != owner {
				b = append(b, o)
			}
		}
		if len(b) == 0 {
			delete(ix.m, k)
		} else {
			ix.m[k] = b
		}
	}
}

// Match находит форму по началу пакета, пришедшего от клиента.
func (ix *Index) Match(pkt []byte) (Owned, bool) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	for p := 2; p <= 8 && p <= len(pkt); p++ {
		if a := ix.m[string(pkt[:p])]; len(a) > 0 {
			return a[0], true
		}
	}
	return Owned{}, false
}

// Replace заменяет все запасы разом (перечитали папку запасов). Запасы с совпавшим началом пакета пропускаются,
// их владельцы возвращаются списком.
func (ix *Index) Replace(stocks map[string]*Stock) (skipped []string) {
	fresh := NewIndex()
	for owner, s := range stocks {
		if fresh.Add(owner, s) != nil {
			skipped = append(skipped, owner)
		}
	}
	ix.mu.Lock()
	ix.m = fresh.m
	ix.mu.Unlock()
	return skipped
}
