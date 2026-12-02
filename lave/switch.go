package lave

import "encoding/json"

// Switcher решает на клиенте, какой формой говорить. Правила:
//   - форма не отвечает (FailAfter запросов рукопожатия подряд без ответа) — пробуем другую, самую непохожую на
//     сгоревшие и подозреваемые;
//   - если подряд не ответили AddrAfter разных форм — дело в адресе или сети, а не в форме: никого не помечаем
//     и ходим по кругу;
//   - другая форма ответила сразу после молчания — молчавшая получает замечание; два замечания — форма сгорела;
//   - сгорели все — замечания снимаются, начинаем заново (запас пора обновить: Exhausted).
type Switcher struct {
	n      int
	dist   [][]uint8
	cur    int
	strike []int // замечания по формам
	streak []int // формы, молчавшие подряд с последнего ответа
	addr   bool  // с последнего ответа молчало столько форм, что дело в адресе
	sess   int   // потоков на текущей форме (для ранней смены)

	FailAfter   int // сколько запросов без ответа считать молчанием формы (по умолчанию 2)
	AddrAfter   int // сколько разных форм подряд без ответа считать бедой адреса (по умолчанию 3)
	RotateEvery int // менять форму сама каждые N потоков; 0 — не менять
	Exhausted   bool
}

type switchState struct {
	Cur    int   `json:"cur"`
	Strike []int `json:"strike"`
}

func NewSwitcher(s *Stock) *Switcher {
	return &Switcher{n: len(s.Forms), dist: s.Dist, strike: make([]int, len(s.Forms)), FailAfter: 2, AddrAfter: 3}
}

// Current — номер формы, которой сейчас говорить.
func (w *Switcher) Current() int { return w.cur }

// Burned сообщает, сгорела ли форма.
func (w *Switcher) Burned(i int) bool { return w.strike[i] >= 2 }

func (w *Switcher) inStreak(i int) bool {
	for _, x := range w.streak {
		if x == i {
			return true
		}
	}
	return false
}

// far — насколько форма i далека от всех форм с замечаниями и от текущей (меньшее из расстояний).
func (w *Switcher) far(i int) int {
	if w.dist == nil {
		return 0
	}
	m := 256
	for j := 0; j < w.n; j++ {
		if j != i && (w.strike[j] > 0 || j == w.cur || w.inStreak(j)) {
			if d := int(w.dist[i][j]); d < m {
				m = d
			}
		}
	}
	return m
}

func (w *Switcher) pick() int {
	best, bestScore := -1, -1
	for pass := 0; pass < 2 && best < 0; pass++ {
		for i := 0; i < w.n; i++ {
			if i == w.cur || w.Burned(i) || (pass == 0 && w.inStreak(i)) {
				continue
			}
			// без замечаний лучше, чем с одним; при равенстве — та, что дальше
			if s := (1-w.strike[i])*1000 + w.far(i); s > bestScore {
				best, bestScore = i, s
			}
		}
	}
	return best
}

// Fail вызывается, когда текущая форма молчит. Возвращает номер формы, на которую перейти.
func (w *Switcher) Fail() int {
	if !w.inStreak(w.cur) {
		w.streak = append(w.streak, w.cur)
	}
	if len(w.streak) >= w.AddrAfter {
		w.addr = true // беда адреса: никого не помечаем, идём по кругу
	}
	if len(w.streak) >= w.alive() {
		w.streak = w.streak[len(w.streak)-1:] // круг пройден, начинаем следующий
	}
	if nx := w.pick(); nx >= 0 {
		w.cur, w.sess = nx, 0
	}
	return w.cur
}

func (w *Switcher) alive() int {
	n := 0
	for i := 0; i < w.n; i++ {
		if !w.Burned(i) {
			n++
		}
	}
	return n
}

// Success вызывается, когда текущая форма получила ответ.
func (w *Switcher) Success() {
	if !w.addr {
		for _, i := range w.streak {
			if i != w.cur {
				w.strike[i]++
			}
		}
	}
	w.streak, w.addr = w.streak[:0], false
	if w.alive() <= 1 { // запас кончился: снимаем замечания со всех, кроме текущей беды
		w.Exhausted = true
		for i := range w.strike {
			if i != w.cur {
				w.strike[i] = 0
			}
		}
	}
}

// NewFlow вызывается в начале каждого потока. Возвращает true, если пора сменить форму заранее.
func (w *Switcher) NewFlow() bool {
	w.sess++
	if w.RotateEvery <= 0 || w.sess <= w.RotateEvery || len(w.streak) > 0 {
		return false
	}
	if nx := w.pick(); nx >= 0 {
		w.cur, w.sess = nx, 1
		return true
	}
	return false
}

// State и Restore — чтобы замечания переживали перезапуск клиента.
func (w *Switcher) State() []byte {
	b, _ := json.Marshal(switchState{w.cur, w.strike})
	return b
}

func (w *Switcher) Restore(data []byte) {
	var s switchState
	if json.Unmarshal(data, &s) != nil || len(s.Strike) != w.n || s.Cur < 0 || s.Cur >= w.n {
		return
	}
	w.cur, w.strike = s.Cur, s.Strike
}
