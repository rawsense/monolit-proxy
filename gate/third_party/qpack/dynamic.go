package qpack

// monolit: приём заголовков с таблицей (RFC 9204). Исходная библиотека таблицу не умеет, поэтому сервер на ней
// объявляет клиенту «таблица 0 байт». nginx объявляет 4096, и по этой настройке сервер отличим. Чтобы объявить то
// же, что nginx, заголовки с таблицей надо уметь читать: Chrome начинает ей пользоваться сразу.
//
// Таблицу ведёт клиент: по своему потоку кодировщика он шлёт команды «вставить», «повторить», «сменить размер».
// В заголовках запроса он ссылается на записи по номерам. Запрос может прийти раньше команды, на которую ссылается,
// тогда он ждёт её. Клиенту по потоку декодера уходят подтверждения: сколько записей принято и какие запросы
// разобраны (так делает nginx: ngx_http_v3_table.c, ngx_http_v3_parse.c).

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/net/http2/hpack"
)

// ErrEncoderStream — ошибка в командах таблицы: соединение закрывают с QPACK_ENCODER_STREAM_ERROR
var ErrEncoderStream = errors.New("qpack: encoder stream error")

// ErrBlocked — ждущих запросов больше, чем разрешено: соединение закрывают с QPACK_DECOMPRESSION_FAILED
var ErrBlocked = errors.New("qpack: too many blocked streams")

type table struct {
	mu         sync.Mutex
	maxCap     uint64 // объявлено клиенту в настройках
	maxBlocked int
	capacity   uint64 // выбрал клиент, не больше maxCap
	size       uint64
	entries    []HeaderField // entries[0] — самая старая запись, её номер — base
	base       uint64
	acked      uint64 // о скольких записях клиенту уже сказано
	blocked    int
	incPending bool          // ждёт отправки «принято столько-то записей»
	wake       chan struct{} // закрывается при каждой вставке
	send       func([]byte)  // поток декодера
}

// NewDynamicDecoder — декодер с таблицей. maxCapacity и maxBlocked — то, что сервер объявил в настройках HTTP/3,
// send пишет в поток декодера
func NewDynamicDecoder(maxCapacity uint64, maxBlocked int, send func([]byte)) *Decoder {
	return &Decoder{t: &table{maxCap: maxCapacity, maxBlocked: maxBlocked, wake: make(chan struct{}), send: send}}
}

func (t *table) inserted() uint64 { return t.base + uint64(len(t.entries)) }

func (t *table) get(abs uint64) (HeaderField, bool) {
	if abs < t.base || abs >= t.inserted() {
		return HeaderField{}, false
	}
	return t.entries[abs-t.base], true
}

func (t *table) evict(room uint64) {
	n := 0
	for n < len(t.entries) && t.size+room > t.capacity {
		t.size -= uint64(len(t.entries[n].Name)+len(t.entries[n].Value)) + 32
		n++
	}
	if n > 0 {
		t.entries = append(t.entries[:0:0], t.entries[n:]...)
		t.base += uint64(n)
	}
}

func (t *table) insert(hf HeaderField) error {
	sz := uint64(len(hf.Name)+len(hf.Value)) + 32
	if sz > t.capacity {
		return fmt.Errorf("%w: entry larger than table", ErrEncoderStream)
	}
	t.evict(sz)
	t.entries = append(t.entries, hf)
	t.size += sz
	close(t.wake)
	t.wake = make(chan struct{})
	return nil
}

type byteReader interface {
	io.Reader
	io.ByteReader
}

func readPrefixInt(r io.ByteReader, first byte, n uint8) (uint64, error) {
	k := uint64(1)<<n - 1
	i := uint64(first) & k
	if i < k {
		return i, nil
	}
	for m := uint(0); m < 63; m += 7 {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		i += uint64(b&127) << m
		if b&128 == 0 {
			return i, nil
		}
	}
	return 0, errVarintOverflow
}

func (t *table) readString(r byteReader, first byte, n uint8, huffman bool) (string, error) {
	l, err := readPrefixInt(r, first, n)
	if err != nil {
		return "", err
	}
	if l > t.maxCap { // запись длиннее таблицы в неё не поместится
		return "", fmt.Errorf("%w: string too long", ErrEncoderStream)
	}
	b := make([]byte, l)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	if huffman {
		return hpack.HuffmanDecodeToString(b)
	}
	return string(b), nil
}

// ReadEncoderStream читает команды таблицы, пока поток жив. Ошибка ErrEncoderStream — повод закрыть соединение
func (d *Decoder) ReadEncoderStream(src io.Reader) error {
	t := d.t
	r := bufio.NewReader(src)
	for {
		b, err := r.ReadByte()
		if err != nil {
			return err
		}
		t.mu.Lock()
		switch {
		case b&0x80 != 0: // вставка, имя — ссылка
			var idx uint64
			if idx, err = readPrefixInt(r, b, 6); err != nil {
				break
			}
			var name HeaderField
			ok := false
			if b&0x40 != 0 {
				if idx < uint64(len(staticTableEntries)) {
					name, ok = staticTableEntries[idx], true
				}
			} else if idx < t.inserted() {
				name, ok = t.get(t.inserted() - 1 - idx)
			}
			if !ok {
				err = fmt.Errorf("%w: bad name reference", ErrEncoderStream)
				break
			}
			var vb byte
			if vb, err = r.ReadByte(); err != nil {
				break
			}
			var v string
			if v, err = t.readString(r, vb, 7, vb&0x80 != 0); err != nil {
				break
			}
			err = t.insert(HeaderField{Name: name.Name, Value: v})
		case b&0x40 != 0: // вставка, имя словами
			var name, v string
			if name, err = t.readString(r, b, 5, b&0x20 != 0); err != nil {
				break
			}
			var vb byte
			if vb, err = r.ReadByte(); err != nil {
				break
			}
			if v, err = t.readString(r, vb, 7, vb&0x80 != 0); err != nil {
				break
			}
			err = t.insert(HeaderField{Name: name, Value: v})
		case b&0x20 != 0: // размер таблицы
			var c uint64
			if c, err = readPrefixInt(r, b, 5); err != nil {
				break
			}
			if c > t.maxCap {
				err = fmt.Errorf("%w: capacity above limit", ErrEncoderStream)
				break
			}
			t.capacity = c
			t.evict(0)
		default: // повтор записи
			var idx uint64
			if idx, err = readPrefixInt(r, b, 5); err != nil {
				break
			}
			hf, ok := HeaderField{}, false
			if idx < t.inserted() {
				hf, ok = t.get(t.inserted() - 1 - idx)
			}
			if !ok {
				err = fmt.Errorf("%w: bad duplicate", ErrEncoderStream)
				break
			}
			err = t.insert(hf)
		}
		if err == nil && r.Buffered() == 0 && t.inserted() > t.acked && !t.incPending { // пачка команд разобрана
			t.incPending = true
			time.AfterFunc(incDelay, t.sendInc)
		}
		t.mu.Unlock()
		if err != nil {
			if errors.Is(err, errVarintOverflow) || isHuffmanErr(err) {
				err = fmt.Errorf("%w: %v", ErrEncoderStream, err)
			}
			return err
		}
	}
}

// Сколько записей принято, клиенту говорим не сразу. Chrome шлёт команды таблицы в одном пакете с запросом, который на
// них ссылается; подтверждение такого запроса уже говорит и о записях. nginx в этом случае шлёт одно подтверждение
// (ngx_http_v3_inc_insert_count_handler идёт после разбора запроса) — и мы ждём, не придёт ли запрос
var incDelay = 2 * time.Millisecond

func (t *table) sendInc() {
	t.mu.Lock()
	t.incPending = false
	var out []byte
	if t.inserted() > t.acked {
		out = appendVarInt(nil, 6, t.inserted()-t.acked)
		t.acked = t.inserted()
	}
	t.mu.Unlock()
	if out != nil {
		t.send(out)
	}
}

func isHuffmanErr(err error) bool {
	return errors.Is(err, hpack.ErrInvalidHuffman) || errors.Is(err, hpack.ErrStringLength)
}

// DecodeStream разбирает заголовки запроса с потока streamID. Если они ссылаются на записи, которых ещё нет, ждёт их,
// пока жив ctx. limit — предел суммарного размера заголовков: дальше него не разбирает
func (d *Decoder) DecodeStream(ctx context.Context, streamID uint64, p []byte, limit int) DecodeFunc {
	if d.t == nil {
		return d.Decode(p)
	}
	fields, err := d.t.decode(ctx, streamID, p, limit)
	i := 0
	return func() (HeaderField, error) {
		if i < len(fields) {
			i++
			return fields[i-1], nil
		}
		if err != nil {
			return HeaderField{}, err
		}
		return HeaderField{}, io.EOF
	}
}

func (t *table) decode(ctx context.Context, streamID uint64, p []byte, limit int) ([]HeaderField, error) {
	enc, p, err := readVarInt(8, p)
	if err != nil {
		return nil, err
	}
	if len(p) == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	sign := p[0]&0x80 != 0
	delta, p, err := readVarInt(7, p)
	if err != nil {
		return nil, err
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	// сколько записей должно быть в таблице, чтобы разобрать этот запрос (RFC 9204, 4.5.1.1)
	var ric uint64
	if enc != 0 {
		maxEntries := t.maxCap / 32
		full := 2 * maxEntries
		if maxEntries == 0 || enc > full {
			return nil, errors.New("qpack: invalid required insert count")
		}
		maxValue := t.inserted() + maxEntries
		ric = maxValue/full*full + enc - 1
		if ric > maxValue {
			if ric <= full {
				return nil, errors.New("qpack: invalid required insert count")
			}
			ric -= full
		}
		if ric == 0 {
			return nil, errors.New("qpack: invalid required insert count")
		}
	}
	var base uint64
	if !sign {
		base = ric + delta
	} else {
		if delta+1 > ric {
			return nil, errors.New("qpack: invalid base")
		}
		base = ric - delta - 1
	}
	if ric > t.inserted() {
		if t.blocked >= t.maxBlocked {
			return nil, ErrBlocked
		}
		t.blocked++
		for ric > t.inserted() {
			wake := t.wake
			t.mu.Unlock()
			select {
			case <-wake:
				t.mu.Lock()
			case <-ctx.Done():
				t.mu.Lock()
				t.blocked--
				return nil, context.Cause(ctx)
			}
		}
		t.blocked--
	}

	dyn := func(abs uint64) (HeaderField, error) {
		hf, ok := HeaderField{}, false
		if abs < ric {
			hf, ok = t.get(abs)
		}
		if !ok {
			return hf, errors.New("qpack: invalid dynamic table reference")
		}
		return hf, nil
	}
	static := func(i uint64) (HeaderField, error) {
		if i >= uint64(len(staticTableEntries)) {
			return HeaderField{}, invalidIndexError(i)
		}
		return staticTableEntries[i], nil
	}
	rd := &Decoder{}
	value := func(hf HeaderField, buf []byte) (HeaderField, []byte, error) {
		if len(buf) == 0 {
			return hf, buf, io.ErrUnexpectedEOF
		}
		v, rest, err := rd.readString(buf, 7, buf[0]&0x80 != 0)
		hf.Value = v
		return hf, rest, err
	}
	var fields []HeaderField
	total := 0
	for len(p) > 0 && total <= limit {
		b := p[0]
		var hf HeaderField
		var idx uint64
		switch {
		case b&0x80 != 0: // запись целиком
			if idx, p, err = readVarInt(6, p); err != nil {
				return fields, err
			}
			if b&0x40 != 0 {
				hf, err = static(idx)
			} else if idx >= base {
				err = errors.New("qpack: invalid dynamic table reference")
			} else {
				hf, err = dyn(base - 1 - idx)
			}
		case b&0xc0 == 0x40: // имя — ссылка, значение словами
			if idx, p, err = readVarInt(4, p); err != nil {
				return fields, err
			}
			if b&0x10 != 0 {
				hf, err = static(idx)
			} else if idx >= base {
				err = errors.New("qpack: invalid dynamic table reference")
			} else {
				hf, err = dyn(base - 1 - idx)
			}
			if err == nil {
				hf, p, err = value(hf, p)
			}
		case b&0xe0 == 0x20: // имя и значение словами
			var name string
			if name, p, err = rd.readString(p, 3, b&0x08 != 0); err != nil {
				return fields, err
			}
			hf, p, err = value(HeaderField{Name: name}, p)
		case b&0xf0 == 0x10: // запись целиком, вставленная после base
			if idx, p, err = readVarInt(4, p); err != nil {
				return fields, err
			}
			hf, err = dyn(base + idx)
		default: // имя — ссылка на запись после base
			if idx, p, err = readVarInt(3, p); err != nil {
				return fields, err
			}
			if hf, err = dyn(base + idx); err == nil {
				hf, p, err = value(hf, p)
			}
		}
		if err != nil {
			return fields, err
		}
		fields = append(fields, hf)
		total += len(hf.Name) + len(hf.Value)
	}
	if ric > 0 { // запрос разобран — подтвердить его клиенту
		if t.acked < ric {
			t.acked = ric
		}
		out := appendVarInt(nil, 7, streamID)
		out[0] |= 0x80
		t.mu.Unlock()
		t.send(out)
		t.mu.Lock()
	}
	return fields, nil
}
