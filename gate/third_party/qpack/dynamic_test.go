package qpack

// Сверка с чужими кодировщиками: наборы github.com/qpackers/qifs (encoded/qpack-05, qifs/*-hq.qif).
// Запуск: QIFS=папка go test -run TestQIFS, в папке — enc/<реализация>__<файл> и qif/<имя>.qif.
// Без QIFS идёт только малый набор из testdata.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func readQIF(t *testing.T, file string) [][]HeaderField {
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var out [][]HeaderField
	var cur []HeaderField
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		if line == "" {
			if cur != nil {
				out = append(out, cur)
				cur = nil
			}
			continue
		}
		name, value, _ := strings.Cut(line, "\t")
		cur = append(cur, HeaderField{Name: name, Value: value})
	}
	if cur != nil {
		out = append(out, cur)
	}
	return out
}

func checkQIFS(t *testing.T, encFile, qifFile string, capacity uint64) {
	want := readQIF(t, qifFile)
	raw, err := os.ReadFile(encFile)
	if err != nil {
		t.Fatal(err)
	}
	var sent bytes.Buffer
	var mu sync.Mutex
	d := NewDynamicDecoder(capacity, 100, func(b []byte) { mu.Lock(); sent.Write(b); mu.Unlock() })
	d.t.capacity = capacity // наборы записаны по черновику: размер таблицы там считается выбранным заранее
	got := map[uint64][]HeaderField{}
	type block struct {
		id uint64
		b  []byte
	}
	var waiting []block
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	try := func(bl block) bool {
		fn := d.DecodeStream(stopped, bl.id, bl.b, 1<<30)
		var fields []HeaderField
		for {
			hf, err := fn()
			if err == io.EOF {
				break
			}
			if errors.Is(err, context.Canceled) { // ждёт записей таблицы
				return false
			}
			if err != nil {
				t.Fatalf("поток %d: %v", bl.id, err)
			}
			fields = append(fields, hf)
		}
		got[bl.id] = fields
		return true
	}
	for len(raw) > 0 {
		if len(raw) < 12 {
			t.Fatal("обрывок в конце файла")
		}
		id, n := binary.BigEndian.Uint64(raw), int(binary.BigEndian.Uint32(raw[8:]))
		data := raw[12 : 12+n]
		raw = raw[12+n:]
		if id != 0 {
			if bl := (block{id, data}); !try(bl) {
				waiting = append(waiting, bl)
			}
			continue
		}
		if err := d.ReadEncoderStream(bytes.NewReader(data)); err != io.EOF {
			t.Fatalf("поток кодировщика: %v", err)
		}
		rest := waiting[:0]
		for _, bl := range waiting {
			if !try(bl) {
				rest = append(rest, bl)
			}
		}
		waiting = rest
	}
	if len(waiting) > 0 {
		t.Fatalf("%d запросов так и не дождались таблицы", len(waiting))
	}
	if len(got) != len(want) {
		t.Fatalf("запросов %d, ждали %d", len(got), len(want))
	}
	for i, w := range want {
		g := got[uint64(i+1)]
		if len(g) != len(w) {
			t.Fatalf("запрос %d: полей %d, ждали %d", i+1, len(g), len(w))
		}
		for j := range w {
			if g[j] != w[j] {
				t.Fatalf("запрос %d, поле %d: %q, ждали %q", i+1, j, g[j], w[j])
			}
		}
	}
	time.Sleep(2 * incDelay)
	mu.Lock()
	defer mu.Unlock()
	if d.t.inserted() > 0 && sent.Len() == 0 {
		t.Fatal("таблица использовалась, а подтверждений нет")
	}
}

func TestQIFS(t *testing.T) {
	dirs := []string{"testdata"}
	if d := os.Getenv("QIFS"); d != "" {
		dirs = append(dirs, d)
	}
	n := 0
	for _, dir := range dirs {
		files, _ := filepath.Glob(filepath.Join(dir, "enc", "*"))
		for _, f := range files {
			base := filepath.Base(f) // nghttp3__fb-req-hq.out.4096.100.1
			_, rest, _ := strings.Cut(base, "__")
			name, _, _ := strings.Cut(rest, ".")
			capacity := uint64(4096)
			if strings.Contains(rest, ".256.") {
				capacity = 256
			}
			n++
			t.Run(base, func(t *testing.T) { checkQIFS(t, f, filepath.Join(dir, "qif", name+".qif"), capacity) })
		}
	}
	if n == 0 {
		t.Fatal("наборов нет")
	}
}

// Запрос, пришедший раньше записи таблицы, ждёт её; сверх предела ждущих — отказ
func TestBlocked(t *testing.T) {
	var sent bytes.Buffer
	var mu sync.Mutex
	d := NewDynamicDecoder(4096, 1, func(b []byte) { mu.Lock(); sent.Write(b); mu.Unlock() })
	// «нужна 1 запись», base 1, ссылка на запись 0
	section := []byte{0x02, 0x00, 0x80}
	done := make(chan []HeaderField)
	go func() {
		fn := d.DecodeStream(context.Background(), 4, section, 1<<20)
		hf, err := fn()
		if err != nil {
			t.Error(err)
		}
		done <- []HeaderField{hf}
	}()
	for { // второй ждущий — уже сверх предела
		d.t.mu.Lock()
		b := d.t.blocked
		d.t.mu.Unlock()
		if b == 1 {
			break
		}
	}
	if _, err := d.DecodeStream(context.Background(), 8, section, 1<<20)(); !errors.Is(err, ErrBlocked) {
		t.Fatalf("ждали отказ по числу ждущих, вышло %v", err)
	}
	// размер 220, вставка «:path» (статическая запись 1) со значением «/x»
	if err := d.ReadEncoderStream(bytes.NewReader([]byte{0x3f, 0xbd, 0x01, 0xc1, 0x02, '/', 'x'})); err != io.EOF {
		t.Fatal(err)
	}
	if got := <-done; got[0] != (HeaderField{Name: ":path", Value: "/x"}) {
		t.Fatalf("вышло %q", got)
	}
	// клиенту: запрос 4 разобран. Отдельного «принята 1 запись» нет: подтверждение запроса говорит и о ней
	time.Sleep(3 * incDelay)
	mu.Lock()
	if !bytes.Equal(sent.Bytes(), []byte{0x84}) {
		t.Fatalf("подтверждения: %x", sent.Bytes())
	}
	mu.Unlock()
	// запись без запроса, который на неё ссылается, подтверждается сама
	if err := d.ReadEncoderStream(bytes.NewReader([]byte{0xc1, 0x02, '/', 'y'})); err != io.EOF {
		t.Fatal(err)
	}
	time.Sleep(3 * incDelay)
	mu.Lock()
	if !bytes.Equal(sent.Bytes(), []byte{0x84, 0x01}) {
		t.Fatalf("подтверждения: %x", sent.Bytes())
	}
	mu.Unlock()
	// ссылка на запись, которой нет
	if _, err := d.DecodeStream(context.Background(), 12, []byte{0x02, 0x00, 0x81}, 1<<20)(); err == nil {
		t.Fatal("ссылка мимо таблицы прошла")
	}
	// команда с записью больше таблицы рвёт соединение
	if err := d.ReadEncoderStream(bytes.NewReader([]byte{0x20})); err != io.EOF { // размер 0
		t.Fatal(err)
	}
	if err := d.ReadEncoderStream(bytes.NewReader([]byte{0xc1, 0x01, 'y'})); !errors.Is(err, ErrEncoderStream) {
		t.Fatalf("ждали ошибку потока кодировщика, вышло %v", err)
	}
}
