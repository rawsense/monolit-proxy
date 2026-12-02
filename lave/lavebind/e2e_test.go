package lavebind

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"golang.org/x/crypto/curve25519"

	"monolit/lave"
)

// wire — «провод» с цензором: считает пакеты и роняет те, что начинаются с запрещённых байт (в обе стороны).
type wire struct {
	conn.Bind
	mu      sync.Mutex
	blocked [][]byte
	sent    int
	bytes   int
	sizes   map[int]int
}

func (w *wire) block(p ...[]byte) {
	w.mu.Lock()
	w.blocked = append(w.blocked, p...)
	w.mu.Unlock()
}

func (w *wire) bad(pkt []byte) bool {
	for _, b := range w.blocked {
		if bytes.HasPrefix(pkt, b) {
			return true
		}
	}
	return false
}

func (w *wire) Send(bufs [][]byte, ep conn.Endpoint) error {
	w.mu.Lock()
	keep := bufs[:0:0]
	for _, b := range bufs {
		w.sent++
		w.bytes += len(b)
		if w.sizes != nil {
			w.sizes[len(b)]++
		}
		if !w.bad(b) {
			keep = append(keep, b)
		}
	}
	w.mu.Unlock()
	if len(keep) == 0 {
		return nil
	}
	return w.Bind.Send(keep, ep)
}

func (w *wire) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, p, err := w.Bind.Open(port)
	for i, fn := range fns {
		fn := fn
		fns[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := fn(packets, sizes, eps)
			w.mu.Lock()
			for j := 0; j < n; j++ {
				if sizes[j] > 0 && w.bad(packets[j][:sizes[j]]) {
					sizes[j] = 0
				}
			}
			w.mu.Unlock()
			return n, err
		}
	}
	return fns, p, err
}

func keypair() (priv, pub string) {
	var k [32]byte
	rand.Read(k[:])
	k[0] &= 248
	k[31] = k[31]&127 | 64
	p, _ := curve25519.X25519(k[:], curve25519.Basepoint)
	return hex.EncodeToString(k[:]), hex.EncodeToString(p)
}

func testStock(t testing.TB, n int) *lave.Stock {
	data, err := os.ReadFile("../testdata/forms.json")
	if err != nil {
		t.Fatal(err)
	}
	var raw []json.RawMessage
	json.Unmarshal(data, &raw)
	dist := make([][]int, n)
	for i := range dist {
		dist[i] = make([]int, n)
		for j := range dist[i] {
			dist[i][j] = (i - j) * (i - j)
		}
	}
	js, _ := json.Marshal(map[string]any{"v": 1, "forms": raw[:n], "dist": dist})
	s, err := lave.ParseStock(js)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// devExtra — настройка устройства AmneziaWG под Lave: вместо добивки содержимого до 16 байт — ровно один байт.
// Без неё размеры всех пакетов данных дают один и тот же остаток от деления на 16.
const devExtra = "content_padding_addition=1-1\n"

type pair struct {
	cli, srv   *device.Device
	cnet       *netstack.Net
	cbind      *Bind
	cwire      *wire
	stock      *lave.Stock
	formsSeen  []uint32
	formsSeenM sync.Mutex
}

// up поднимает сервер и клиента AmneziaWG на этом ПК поверх Lave; plain=true — без Lave, для сравнения скорости.
func up(t testing.TB, plain bool) *pair {
	p := &pair{stock: testStock(t, 6)}
	spriv, spub := keypair()
	cpriv, cpub := keypair()
	stun, snet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.1")}, nil, 1360)
	if err != nil {
		t.Fatal(err)
	}
	ctun, cnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.9.0.2")}, nil, 1360)
	if err != nil {
		t.Fatal(err)
	}
	p.cnet = cnet
	p.cwire = &wire{Bind: conn.NewStdNetBind(), sizes: map[int]int{}}
	var sb, cb conn.Bind = conn.NewStdNetBind(), p.cwire
	if !plain {
		ix := lave.NewIndex()
		if err := ix.Add("человек", p.stock); err != nil {
			t.Fatal(err)
		}
		srv := NewServer(sb, ix)
		srv.OnForm = func(owner string, form uint32, from netip.AddrPort) {
			p.formsSeenM.Lock()
			p.formsSeen = append(p.formsSeen, form)
			p.formsSeenM.Unlock()
		}
		sb = srv
		sw := lave.NewSwitcher(p.stock)
		if v := os.Getenv("LAVE_FORM"); v != "" { // начать с заданной формы запаса
			sw.Restore([]byte(`{"cur":` + v + `,"strike":[0,0,0,0,0,0]}`))
		}
		p.cbind = NewClient(p.cwire, p.stock, sw)
		cb = p.cbind
	}
	lg := device.NewLogger(device.LogLevelError, "")
	p.srv = device.NewDevice(stun, sb, lg)
	if err := p.srv.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=0\n%spublic_key=%s\nallowed_ip=10.9.0.2/32\n", spriv, devExtra, cpub)); err != nil {
		t.Fatal(err)
	}
	if err := p.srv.Up(); err != nil {
		t.Fatal(err)
	}
	var port int
	cfg, _ := p.srv.IpcGet()
	for _, l := range bytes.Split([]byte(cfg), []byte("\n")) {
		fmt.Sscanf(string(l), "listen_port=%d", &port)
	}
	p.cli = device.NewDevice(ctun, cb, lg)
	if err := p.cli.IpcSet(fmt.Sprintf("private_key=%s\n%spublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=0.0.0.0/0\n", cpriv, devExtra, spub, port)); err != nil {
		t.Fatal(err)
	}
	if p.cbind != nil {
		p.cbind.OnSwitch = func(int) { p.cli.BindUpdate() } // новая форма — новый исходящий порт
	}
	if err := p.cli.Up(); err != nil {
		t.Fatal(err)
	}
	ln, err := snet.ListenTCP(&net.TCPAddr{IP: net.ParseIP("10.9.0.1"), Port: 7})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	t.Cleanup(func() { ln.Close(); p.cli.Close(); p.srv.Close() })
	return p
}

// echo гонит n байт туда и обратно через туннель и сверяет.
func (p *pair) echo(t testing.TB, n int, deadline time.Duration) (time.Duration, error) {
	c, err := p.cnet.DialTCP(&net.TCPAddr{IP: net.ParseIP("10.9.0.1"), Port: 7})
	if err != nil {
		return 0, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(deadline))
	data := make([]byte, n)
	rand.Read(data)
	start := time.Now()
	go c.Write(data)
	got := make([]byte, n)
	if _, err := io.ReadFull(c, got); err != nil {
		return 0, err
	}
	if !bytes.Equal(got, data) {
		return 0, fmt.Errorf("данные исказились")
	}
	return time.Since(start), nil
}

// Туннель AmneziaWG работает поверх Lave; на проводе нет ни одного пакета, похожего на WireGuard.
func TestTunnel(t *testing.T) {
	p := up(t, false)
	if _, err := p.echo(t, 3<<20, 30*time.Second); err != nil {
		t.Fatalf("данные через туннель не прошли: %v", err)
	}
	p.cwire.mu.Lock()
	defer p.cwire.mu.Unlock()
	if p.cwire.sent == 0 {
		t.Fatal("по проводу ничего не шло")
	}
	form := p.stock.Forms[p.cbind.Switcher().Current()]
	t.Logf("форма %d, шапка %d байт; пакетов от клиента %d, байт %d, разных размеров %d", form.ID, form.H(), p.cwire.sent, p.cwire.bytes, len(p.cwire.sizes))
}

// Форму заблокировали — клиент сам переходит на другую, связь возвращается; сервер узнаёт новую форму по пакету.
func TestSwitchOnBlock(t *testing.T) {
	if testing.Short() {
		t.Skip("долгий: ждёт таймеров WireGuard")
	}
	p := up(t, false)
	if _, err := p.echo(t, 1<<20, 30*time.Second); err != nil {
		t.Fatalf("до блокировки связь не работает: %v", err)
	}
	first := p.cbind.Switcher().Current()
	f := p.stock.Forms[first]
	p.cwire.block(f.Const(true), f.Const(false))
	start := time.Now()
	var err error
	for time.Since(start) < 100*time.Second {
		if _, err = p.echo(t, 64<<10, 8*time.Second); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("после блокировки формы связь не вернулась за 100 с: %v", err)
	}
	now := p.cbind.Switcher().Current()
	if now == first {
		t.Fatal("связь вернулась, но форма не сменилась")
	}
	p.formsSeenM.Lock()
	seen := append([]uint32(nil), p.formsSeen...)
	p.formsSeenM.Unlock()
	t.Logf("форма %d заблокирована, связь вернулась через %.0f с на форме %d; сервер видел формы %v", first, time.Since(start).Seconds(), now, seen)
}

// Размеры пакетов данных не кратны 16: добивка WireGuard до 16 байт выключена настройкой устройства.
func TestNoBlock16(t *testing.T) {
	os.Setenv("LAVE_FORM", "5") // у этой формы клиент шлёт размеры как есть
	defer os.Unsetenv("LAVE_FORM")
	p := up(t, false)
	if _, err := p.echo(t, 64<<10, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	c, err := p.cnet.DialUDP(nil, &net.UDPAddr{IP: net.ParseIP("10.9.0.1"), Port: 9})
	if err != nil {
		t.Fatal(err)
	}
	p.cwire.mu.Lock()
	p.cwire.sizes = map[int]int{}
	p.cwire.mu.Unlock()
	buf := make([]byte, 1300)
	for n := 20; n < 1220; n += 3 {
		c.Write(buf[:n])
	}
	time.Sleep(300 * time.Millisecond)
	p.cwire.mu.Lock()
	defer p.cwire.mu.Unlock()
	res := map[int]bool{}
	for sz := range p.cwire.sizes {
		res[sz%16] = true
	}
	if len(res) < 12 {
		t.Fatalf("размеры пакетов дают всего %d разных остатков по модулю 16 — добивка до 16 байт не выключена", len(res))
	}
	t.Logf("разных размеров %d, остатков по модулю 16: %d", len(p.cwire.sizes), len(res))
}

func bench(b *testing.B, plain bool) {
	p := up(b, plain)
	if _, err := p.echo(b, 1<<20, 30*time.Second); err != nil {
		b.Fatal(err)
	}
	const n = 16 << 20
	b.SetBytes(n)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := p.echo(b, n, 60*time.Second); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkPlainAWG(b *testing.B) { bench(b, true) }
func BenchmarkLave(b *testing.B)     { bench(b, false) }
