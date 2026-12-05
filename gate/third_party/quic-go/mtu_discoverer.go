package quic

import (
	"time"

	"github.com/apernet/quic-go/internal/ackhandler"
	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/utils"
	"github.com/apernet/quic-go/internal/wire"
	"github.com/apernet/quic-go/qlog"
	"github.com/apernet/quic-go/qlogwriter"
)

type mtuDiscoverer interface {
	// Start starts the MTU discovery process.
	// It's unnecessary to call ShouldSendProbe before that.
	Start(now monotime.Time)
	ShouldSendProbe(now monotime.Time) bool
	CurrentSize() protocol.ByteCount
	GetPing(now monotime.Time) (ping ackhandler.Frame, datagramSize protocol.ByteCount)
	Reset(now monotime.Time, start, max protocol.ByteCount)
}

// monolit: поиск размера пакета — как у nginx (ngx_event_quic_migration.c), а не лесенкой quic-go: по ней сервер
// узнаётся с первого же пробного пакета. Через 100 мс после рукопожатия — проба сразу наибольшего размера, который
// объявил клиент. Дошла — поиск окончен. Не дошла с трёх попыток — этот размер становится верхней границей, дальше
// делим отрезок пополам, пока он не сузится до 16 байт.
const (
	mtuProbeDelay = 100 * time.Millisecond // NGX_QUIC_PATH_MTU_DELAY
	mtuPrecision  = 16                     // NGX_QUIC_PATH_MTU_PRECISION
	mtuRetries    = 3                      // NGX_QUIC_PATH_RETRIES
)

type mtuFinder struct {
	rttStats *utils.RTTStats

	cur      protocol.ByteCount // размер, который точно проходит
	max      protocol.ByteCount // верхняя граница; 0 — ещё не знаем
	peerMax  protocol.ByteCount // наибольший размер, который принимает клиент
	probe    protocol.ByteCount // размер пробного пакета
	next     monotime.Time      // когда слать пробу; ноль — поиск не начат
	inFlight bool
	tries    int
	finished bool

	// The generation is used to ignore ACKs / losses for probe packets sent before a reset.
	generation uint8

	limit   protocol.ByteCount // больше с этой машины не уйдёт: MTU сети 1500 минус заголовки IP и UDP
	wake    func()             // будит отправку, когда подошёл срок пробы
	qlogger qlogwriter.Recorder
}

var _ mtuDiscoverer = &mtuFinder{}

func newMTUDiscoverer(
	rttStats *utils.RTTStats,
	start, max protocol.ByteCount,
	qlogger qlogwriter.Recorder,
	wake func(),
	limit protocol.ByteCount,
) *mtuFinder {
	f := &mtuFinder{rttStats: rttStats, qlogger: qlogger, wake: wake, limit: limit}
	f.init(start, max)
	return f
}

func (f *mtuFinder) init(start, max protocol.ByteCount) {
	f.cur, f.peerMax, f.max = start, max, 0
	f.inFlight, f.finished, f.tries = false, false, 0
	f.next = 0
}

// schedule — ngx_quic_discover_path_mtu
func (f *mtuFinder) schedule(now monotime.Time) {
	if f.max != 0 {
		if f.max-f.cur <= mtuPrecision {
			f.finished = true
			return
		}
		f.probe = (f.cur + f.max) / 2
	} else {
		f.probe = f.cur * 2
		if f.probe >= f.peerMax {
			f.probe, f.max = f.peerMax, f.peerMax
		}
	}
	// Пакет больше MTU сети система не отправит. nginx получает от неё отказ и тут же сужает отрезок, не тратя попытку
	for f.limit > 0 && f.probe > f.limit {
		f.max = f.probe
		if f.max-f.cur <= mtuPrecision {
			f.finished = true
			return
		}
		f.probe = (f.cur + f.max) / 2
	}
	f.tries = 0
	f.next = now.Add(mtuProbeDelay)
	if f.wake != nil {
		time.AfterFunc(mtuProbeDelay+time.Millisecond, f.wake)
	}
}

func (f *mtuFinder) Start(now monotime.Time) { f.schedule(now) }

func (f *mtuFinder) ShouldSendProbe(now monotime.Time) bool {
	if f.next.IsZero() || f.inFlight || f.finished {
		return false
	}
	return !now.Before(f.next)
}

func (f *mtuFinder) GetPing(now monotime.Time) (ackhandler.Frame, protocol.ByteCount) {
	f.inFlight = true
	return ackhandler.Frame{
		Frame:   &wire.PingFrame{},
		Handler: &mtuFinderAckHandler{mtuFinder: f, generation: f.generation},
	}, f.probe
}

func (f *mtuFinder) CurrentSize() protocol.ByteCount { return f.cur }

func (f *mtuFinder) Reset(now monotime.Time, start, max protocol.ByteCount) {
	f.generation++
	f.init(start, max)
	f.schedule(now)
}

type mtuFinderAckHandler struct {
	*mtuFinder
	generation uint8
}

var _ ackhandler.FrameHandler = &mtuFinderAckHandler{}

func (h *mtuFinderAckHandler) OnAcked(wire.Frame) {
	if h.generation != h.mtuFinder.generation || !h.inFlight {
		return
	}
	h.inFlight = false
	h.cur = h.probe
	h.schedule(monotime.Now())
	if h.qlogger != nil {
		h.qlogger.RecordEvent(qlog.MTUUpdated{Value: int(h.cur), Done: h.finished})
	}
}

func (h *mtuFinderAckHandler) OnLost(wire.Frame) {
	if h.generation != h.mtuFinder.generation || !h.inFlight {
		return
	}
	h.inFlight = false
	if h.tries++; h.tries < mtuRetries { // тот же размер ещё раз
		h.next = monotime.Now()
		if h.wake != nil {
			h.wake()
		}
		return
	}
	h.max = h.probe
	h.schedule(monotime.Now())
}
