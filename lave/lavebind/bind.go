// Package lavebind ставит слой Lave между устройством AmneziaWG и сокетом: устройство думает, что говорит обычным
// WireGuard, а на проводе идут пакеты в форме. Само устройство не меняется, кроме одного: добивку до 16 байт
// у него надо выключить (см. PATCH.md), иначе размеры пакетов кратны 16.
package lavebind

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"

	"monolit/lave"
)

type session struct {
	mu    sync.Mutex
	codec *lave.Codec
	owner string
	round int // сколько кругов пустышек до рукопожатия уже отвечено (сервер)
	last  atomic.Int64
}

// Bind — conn.Bind со слоем Lave. Клиент создаётся NewClient, сервер — NewServer.
type Bind struct {
	inner conn.Bind
	seq   atomic.Uint64

	// клиент
	client bool
	stock  *lave.Stock
	sw     *lave.Switcher
	mu     sync.Mutex
	cur    *session
	unans  int           // запросов рукопожатия без ответа на текущей форме
	fresh  bool          // поток только начат: перед рукопожатием идут круги пустышек
	wake   chan struct{} // пришёл пакет от сервера (для кругов)
	// OnSwitch вызывается после смены формы (номер новой формы). Сменить исходящий порт — дело вызывающего:
	// обычно это go device.BindUpdate().
	OnSwitch func(form int)
	// RoundWait — сколько ждать ответа сервера на пустышку круга.
	RoundWait time.Duration

	// сервер
	index *lave.Index
	smu   sync.RWMutex
	sess  map[netip.AddrPort]*session
	// OnForm вызывается, когда с адреса впервые пришёл пакет в форме владельца (для учёта и журнала).
	OnForm func(owner string, form uint32, from netip.AddrPort)
}

// NewClient — слой для клиента: говорит формой, которую выбирает переключатель.
func NewClient(inner conn.Bind, stock *lave.Stock, sw *lave.Switcher) *Bind {
	b := &Bind{inner: inner, client: true, stock: stock, sw: sw, wake: make(chan struct{}, 1), RoundWait: 250 * time.Millisecond}
	b.setForm(sw.Current())
	return b
}

// NewServer — слой для сервера: узнаёт форму по началу пакета, отвечает той же формой.
func NewServer(inner conn.Bind, index *lave.Index) *Bind {
	return &Bind{inner: inner, index: index, sess: map[netip.AddrPort]*session{}}
}

func (b *Bind) seed() (s [32]byte) {
	n := b.seq.Add(1)
	t := uint64(time.Now().UnixNano())
	for i := 0; i < 8; i++ {
		s[i], s[8+i] = byte(n>>(8*i)), byte(t>>(8*i))
	}
	return
}

func (b *Bind) setForm(i int) {
	b.cur = &session{codec: lave.NewCodec(b.stock.Forms[i], true, b.seed())}
	b.unans, b.fresh = 0, true
}

// Switcher отдаёт переключатель форм клиента (для сохранения состояния между запусками).
func (b *Bind) Switcher() *lave.Switcher { return b.sw }

// Rotate — ранняя смена формы в начале нового потока, если переключатель считает, что пора.
func (b *Bind) Rotate() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sw.NewFlow() {
		b.setForm(b.sw.Current())
	} else {
		b.cur.codec.Reset()
		b.fresh = true
	}
}

func addrOf(ep conn.Endpoint) netip.AddrPort {
	if e, ok := ep.(*conn.StdNetEndpoint); ok {
		return e.AddrPort
	}
	a, _ := netip.ParseAddrPort(ep.DstToString())
	return a
}

func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.inner.Open(port)
	if err != nil {
		return nil, 0, err
	}
	out := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		out[i] = b.wrapReceive(fn)
	}
	if b.client {
		b.Rotate()
	}
	return out, actual, nil
}

func (b *Bind) Close() error                                  { return b.inner.Close() }
func (b *Bind) SetMark(mark uint32) error                     { return b.inner.SetMark(mark) }
func (b *Bind) BatchSize() int                                { return b.inner.BatchSize() }
func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) { return b.inner.ParseEndpoint(s) }

// lookup находит сеанс сервера по адресу и началу пакета; при новой форме с этого адреса заводит новый.
func (b *Bind) lookup(addr netip.AddrPort, pkt []byte) *session {
	b.smu.RLock()
	s := b.sess[addr]
	b.smu.RUnlock()
	if s != nil && s.codec.Match(pkt) {
		return s
	}
	o, ok := b.index.Match(pkt)
	if !ok {
		return nil
	}
	s = &session{codec: lave.NewCodec(o.Form, false, b.seed()), owner: o.Owner}
	b.smu.Lock()
	if len(b.sess) > 4096 { // чистим молчащие дольше пяти минут
		old := time.Now().Add(-5 * time.Minute).UnixNano()
		for k, v := range b.sess {
			if v.last.Load() < old {
				delete(b.sess, k)
			}
		}
	}
	b.sess[addr] = s
	b.smu.Unlock()
	if b.OnForm != nil {
		b.OnForm(o.Owner, o.Form.ID, addr)
	}
	return s
}

func (b *Bind) wrapReceive(fn conn.ReceiveFunc) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, err := fn(packets, sizes, eps)
		if err != nil {
			return n, err
		}
		for i := 0; i < n; i++ {
			if sizes[i] == 0 {
				continue
			}
			pkt := packets[i][:sizes[i]]
			var s *session
			if b.client {
				b.mu.Lock()
				s = b.cur
				b.mu.Unlock()
				if !s.codec.Match(pkt) {
					sizes[i] = 0
					continue
				}
				select {
				case b.wake <- struct{}{}:
				default:
				}
			} else if s = b.lookup(addrOf(eps[i]), pkt); s == nil {
				sizes[i] = 0
				continue
			}
			s.last.Store(time.Now().UnixNano())
			s.mu.Lock()
			wg := s.codec.Decode(pkt)
			var echo [][]byte
			if wg == nil {
				if !b.client { // пустышка круга перед рукопожатием: сервер отвечает своей
					if s.codec.Round(s.round, func(p []byte) { echo = append(echo, append([]byte(nil), p...)) }) {
						s.round++
					}
				}
			} else if wg[0] == 4 {
				s.codec.Echo(func(p []byte) { echo = append(echo, append([]byte(nil), p...)) })
			}
			s.mu.Unlock()
			if len(echo) > 0 {
				b.sendChunks(echo, eps[i])
			}
			if wg == nil {
				sizes[i] = 0
				continue
			}
			if b.client {
				b.mu.Lock()
				if s == b.cur {
					b.unans = 0
					b.sw.Success()
				}
				b.mu.Unlock()
			}
			sizes[i] = copy(packets[i], wg)
		}
		return n, nil
	}
}

func (b *Bind) sendChunks(bufs [][]byte, ep conn.Endpoint) error {
	bs := max(1, b.inner.BatchSize())
	for len(bufs) > 0 {
		k := min(bs, len(bufs))
		if err := b.inner.Send(bufs[:k], ep); err != nil {
			return err
		}
		bufs = bufs[k:]
	}
	return nil
}

// Send оборачивает пакеты устройства в форму и отправляет.
func (b *Bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	var s *session
	rounds := false
	if b.client {
		b.mu.Lock()
		for _, wg := range bufs {
			if len(wg) == 148 && wg[0] == 1 && wg[1] == 0 { // запрос рукопожатия
				if b.unans >= b.sw.FailAfter {
					nx := b.sw.Fail()
					b.setForm(nx)
					if b.OnSwitch != nil {
						go b.OnSwitch(nx)
					}
				}
				b.unans++
				rounds = b.fresh
				b.fresh = false
			}
		}
		s = b.cur
		b.mu.Unlock()
	} else {
		b.smu.RLock()
		s = b.sess[addrOf(ep)]
		b.smu.RUnlock()
		if s == nil {
			return nil // с этого адреса ещё ничего не приходило: говорить нечем
		}
	}
	if rounds {
		b.prelude(s, ep)
	}
	out := make([][]byte, 0, len(bufs)+4)
	s.mu.Lock()
	for _, wg := range bufs {
		s.codec.Wrap(wg, func(p []byte) { out = append(out, append([]byte(nil), p...)) })
	}
	s.mu.Unlock()
	return b.sendChunks(out, ep)
}

// prelude — обмен пустышками по кругам перед первым рукопожатием потока: клиент шлёт, ждёт ответа сервера, шлёт следующую.
func (b *Bind) prelude(s *session, ep conn.Endpoint) {
	for i := 0; ; i++ {
		var p []byte
		s.mu.Lock()
		ok := s.codec.Round(i, func(q []byte) { p = append([]byte(nil), q...) })
		s.mu.Unlock()
		if !ok {
			return
		}
		select {
		case <-b.wake:
		default:
		}
		if b.inner.Send([][]byte{p}, ep) != nil {
			return
		}
		select {
		case <-b.wake:
		case <-time.After(b.RoundWait):
		}
	}
}
