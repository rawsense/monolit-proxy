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
)

const (
	padFrames  = 8     // сколько первых кусков тела идут в рамках
	padMaxData = 16000 // данных в одной рамке
	padShort   = 900   // кусок короче добивается до 900–1400 байт, остальные получают до 256 байт
	padEnd     = 0xFFFF
)

func padLen(data int) int {
	if data < padShort {
		return padShort - data + mrand.IntN(500)
	}
	return mrand.IntN(256)
}

// padWriter: читает тело и отдаёт его рамками
type padWriter struct {
	src  io.Reader
	n    int    // рамок отдано
	raw  bool   // рамки кончились, дальше как есть
	rest []byte // недоотданный хвост рамки
}

func newPadWriter(src io.Reader) *padWriter { return &padWriter{src: src} }

func (w *padWriter) Read(p []byte) (int, error) {
	if len(w.rest) > 0 {
		n := copy(p, w.rest)
		w.rest = w.rest[n:]
		return n, nil
	}
	if w.raw {
		return w.src.Read(p)
	}
	if w.n >= padFrames {
		w.raw = true
		w.rest = []byte{0, 0, 0xFF, 0xFF}
		return w.Read(p)
	}
	data := make([]byte, padMaxData)
	n, err := w.src.Read(data)
	if n == 0 {
		return 0, err
	}
	pad := padLen(n)
	frame := make([]byte, 4+n+pad)
	binary.BigEndian.PutUint16(frame, uint16(n))
	binary.BigEndian.PutUint16(frame[2:], uint16(pad))
	copy(frame[4:], data[:n])
	rand.Read(frame[4+n:])
	w.n++
	w.rest = frame
	m := copy(p, w.rest)
	w.rest = w.rest[m:]
	return m, nil // ошибку чтения (конец тела) вернёт следующий вызов
}

func (w *padWriter) Close() error {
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
