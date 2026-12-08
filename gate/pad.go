package main

// Набивка первых пакетов туннеля. Внутри туннеля человек открывает сайт, и первые пакеты идут характерными размерами:
// приветствие клиента TLS, ответ сервера с сертификатом, короткое завершение. По этим размерам туннель отличим от
// обычного сайта, даже когда всё зашифровано. Поэтому первые куски тела запроса и ответа идут в рамках со случайной
// добавкой, дальше — как есть.
//
// Рамка: длина данных (2 байта), длина добавки (2 байта), данные, добавка. Рамка «0, 0xFFFF» — конец рамок: дальше
// тело идёт без изменений. Клиент просит набивку заголовком X-Pad: 1; ворота отвечают X-Pad: 2, когда тело ответа
// в рамках. Тот же код — в клиенте: third_party/xray-core/transport/internet/splithttp/pad_monolit.go

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	mrand "math/rand/v2"
	"sync"
	"time"
)

const (
	padFrames  = 8     // сколько первых кусков тела идут в рамках
	padMaxData = 16000 // данных в одной рамке
	padShort   = 900   // кусок короче добивается до 900–1400 байт, остальные получают до 256 байт
	padEnd     = 0xFFFF

	padDecoyFor = 1500 * time.Millisecond // ложные рамки идут только в начале потока
)

func padLen(data int) int {
	if data < padShort {
		return padShort - data + mrand.IntN(500)
	}
	return mrand.IntN(256)
}

// padWriter: читает тело и отдаёт его рамками. Пока идут рамки, в случайные моменты вставляет ложные — без данных,
// с одной добавкой. Набивка прячет размеры, но не порядок: «коротко туда, длинно обратно, коротко туда» остаётся
// рисунком рукопожатия сайта внутри туннеля. Ложные рамки в обе стороны этот порядок ломают. Читатель рамку без
// данных пропускает, поэтому прежние ворота и клиенты такие рамки понимают
type padWriter struct {
	src    io.Reader
	n      int    // рамок с данными отдано
	raw    bool   // рамки кончились, дальше как есть
	rest   []byte // недоотданный хвост рамки
	err    error  // ошибка чтения тела, пришедшая вместе с данными: вернётся следующим вызовом
	ch     chan padChunk
	done   chan struct{}
	once   sync.Once
	decoys int       // сколько ложных рамок ещё можно вставить
	next   time.Time // когда следующая
	until  time.Time // позже ложных рамок нет: рукопожатие сайта давно прошло
}

type padChunk struct {
	b   []byte
	err error
}

func newPadWriter(src io.Reader) *padWriter {
	now := time.Now()
	w := &padWriter{src: src, ch: make(chan padChunk), done: make(chan struct{}), decoys: 2 + mrand.IntN(3), until: now.Add(padDecoyFor)}
	w.next = now.Add(padDecoyGap())
	go w.pump()
	return w
}

func padDecoyGap() time.Duration { return time.Duration(20+mrand.IntN(380)) * time.Millisecond }

// pump читает тело, пока идут рамки: так Read ждёт сразу и данных, и срока ложной рамки. Отдав последний кусок
// для рамки, выходит — дальше тело читает сам Read, без посредника
func (w *padWriter) pump() {
	for sent := 0; sent < padFrames; {
		b := make([]byte, padMaxData)
		n, err := w.src.Read(b)
		if n == 0 && err == nil {
			continue
		}
		select {
		case w.ch <- padChunk{b[:n], err}:
		case <-w.done:
			return
		}
		if err != nil {
			return
		}
		sent++
	}
}

func (w *padWriter) Read(p []byte) (int, error) {
	if len(w.rest) > 0 {
		n := copy(p, w.rest)
		w.rest = w.rest[n:]
		return n, nil
	}
	if w.err != nil {
		return 0, w.err
	}
	if w.raw {
		return w.src.Read(p)
	}
	if w.n >= padFrames {
		w.raw = true
		w.rest = []byte{0, 0, 0xFF, 0xFF}
		return w.Read(p)
	}
	var timer <-chan time.Time
	if w.decoys > 0 {
		if now := time.Now(); now.Before(w.until) {
			t := time.NewTimer(max(w.next.Sub(now), 0))
			defer t.Stop()
			timer = t.C
		} else {
			w.decoys = 0
		}
	}
	var frame []byte
	select {
	case <-w.done: // закрыли посреди ожидания: насос уже вышел. В клиенте без этого Read висел вечно (08.12.2026);
		// здесь Read и Close идут друг за другом, но держим код одинаковым
		return 0, io.ErrClosedPipe
	case c := <-w.ch:
		if len(c.b) == 0 {
			w.err = c.err
			return 0, c.err
		}
		pad := padLen(len(c.b))
		frame = make([]byte, 4+len(c.b)+pad)
		binary.BigEndian.PutUint16(frame, uint16(len(c.b)))
		binary.BigEndian.PutUint16(frame[2:], uint16(pad))
		copy(frame[4:], c.b)
		rand.Read(frame[4+len(c.b):])
		w.n++
		w.err = c.err
	case <-timer: // ложная рамка
		w.decoys--
		w.next = time.Now().Add(padDecoyGap())
		pad := 40 + mrand.IntN(1100)
		frame = make([]byte, 4+pad)
		binary.BigEndian.PutUint16(frame[2:], uint16(pad))
		rand.Read(frame[4:])
	}
	w.rest = frame
	m := copy(p, w.rest)
	w.rest = w.rest[m:]
	return m, nil
}

func (w *padWriter) Close() error {
	w.once.Do(func() { close(w.done) })
	if c, ok := w.src.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

// padReader: читает тело в рамках и отдаёт данные без добавок
type padReader struct {
	src  io.Reader
	raw  bool
	data int // осталось данных текущей рамки
	pad  int // осталось добавки после них
}

func newPadReader(src io.Reader) *padReader { return &padReader{src: src} }

func (r *padReader) Read(p []byte) (int, error) {
	for {
		if r.raw {
			return r.src.Read(p)
		}
		if r.data > 0 {
			if len(p) > r.data {
				p = p[:r.data]
			}
			n, err := r.src.Read(p)
			r.data -= n
			if n > 0 {
				return n, nil
			}
			return 0, err
		}
		if r.pad > 0 {
			if _, err := io.CopyN(io.Discard, r.src, int64(r.pad)); err != nil {
				return 0, err
			}
			r.pad = 0
		}
		var h [4]byte
		if _, err := io.ReadFull(r.src, h[:]); err != nil {
			return 0, err // io.EOF на границе рамки — обычный конец тела
		}
		d, pd := int(binary.BigEndian.Uint16(h[:])), int(binary.BigEndian.Uint16(h[2:]))
		if d == 0 && pd == padEnd {
			r.raw = true
			continue
		}
		r.data, r.pad = d, pd
	}
}

func (r *padReader) Close() error {
	if c, ok := r.src.(io.Closer); ok {
		return c.Close()
	}
	return nil
}
