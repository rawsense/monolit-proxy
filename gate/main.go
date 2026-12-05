// monolit-gate — «ворота»: вход по HTTP/3 (UDP 443) перед обычным Xray.
//
// Постороннему отдаёт ту же страницу сайта, что открывается по TCP. Запрос на секретный путь передаёт во вход
// XHTTP обычного Xray через локальный сокет. Сам Xray вход XHTTP по HTTP/3 держать умеет, но на любой чужой путь
// отвечает пустым 404: сайт, который по TCP показывает страницу, а по HTTP/3 — ничего, выдаёт себя.
// Готовый веб-сервер сюда не ставим: у nginx и Caddy нет BBR, на мобильной сети скорость была бы ниже.
//
// Запуск: monolit-gate -c gate.json
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion"
	"golang.org/x/net/http2"
)

type config struct {
	Listen string `json:"listen"` // адрес UDP, «0.0.0.0:443»
	Cert   string `json:"cert"`
	Key    string `json:"key"`
	Path   string `json:"path"`   // секретный путь туннеля, «/abc123»: он и всё под ним идёт в Xray
	Tunnel string `json:"tunnel"` // вход XHTTP обычного Xray: «unix:/dev/shm/monolit-xh.sock» или «tcp:127.0.0.1:4438»
	Proxy  bool   `json:"proxy"`  // слать входу строку PROXY с адресом человека (у входа acceptProxyProtocol)
	RealIP bool   `json:"realIp"` // или называть адрес заголовками X-Real-IP и X-Forwarded-For (вход основного сервера верит им, как от nginx)
	Page   string `json:"page"`   // страница сайта для посторонних: «http://127.0.0.1:8081»
	// Страница через тот же вход веб-сервера, куда попадает посетитель по TCP: сокет nginx, перед запросом строка PROXY
	// с адресом человека. Тогда ответы по HTTP/3 и по TCP — от одного сервера и совпадают до мелочей (сжатие, HEAD,
	// отказ на слишком длинный адрес). Задан — page не используется
	PageSock string `json:"pageSock"` // «/dev/shm/monolit-tls.sock»
	PageTLS  bool   `json:"pageTls"`  // на сокете TLS (сайт для входа Reality)
	// Вход по TCP для запасного пути Basalt: тот же туннель, но человек пришёл через nginx (основной сервер) или через
	// Reality (нода), и те отдают его запросы сюда по HTTP/2 без TLS. Нужен ради набивки первых пакетов (pad.go): её
	// снимают ворота, а не Xray. «unix:/dev/shm/monolit-gt.sock» или «tcp:127.0.0.1:3333»
	H2 string `json:"h2"`
	// в начале каждого соединения этого входа — строка PROXY с адресом человека (так отдаёт Reality ноды)
	H2Proxy bool `json:"h2Proxy"`
	// Другие имена сайта со своими сертификатами (имена дополнительных адресов сервера): выбираются по имени из рукопожатия
	Certs []struct {
		Name string `json:"name"`
		Cert string `json:"cert"`
		Key  string `json:"key"`
	} `json:"certs"`
}

// Сертификат перечитывается, когда файл обновился: продление не должно требовать перезапуска
type certStore struct {
	cert, key string
	mu        sync.Mutex
	at        time.Time
	mod       time.Time
	cur       *tls.Certificate
}

func (s *certStore) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != nil && time.Since(s.at) < time.Minute {
		return s.cur, nil
	}
	s.at = time.Now()
	st, err := os.Stat(s.cert)
	if err == nil && s.cur != nil && st.ModTime().Equal(s.mod) {
		return s.cur, nil
	}
	c, err2 := tls.LoadX509KeyPair(s.cert, s.key)
	if err2 != nil {
		if s.cur != nil { // новый файл битый или недописан — работаем на прежнем
			log.Printf("сертификат не перечитан: %v", err2)
			return s.cur, nil
		}
		return nil, err2
	}
	if err == nil {
		s.mod = st.ModTime()
	}
	s.cur = &c
	return s.cur, nil
}

// Пределы соединений: без них ворота можно завалить соединениями, и они перестанут отвечать всем. За одним адресом
// оператора бывает много телефонов, поэтому предел с адреса щедрый
const (
	maxConns      = 4096
	maxConnsPerIP = 96
)

type limiter struct {
	mu    sync.Mutex
	total int
	by    map[string]int
}

func (l *limiter) add(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= maxConns || l.by[ip] >= maxConnsPerIP {
		return false
	}
	l.total++
	l.by[ip]++
	return true
}

func (l *limiter) done(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.by[ip]--; l.by[ip] <= 0 {
		delete(l.by, ip)
	}
}

type connKey struct{}

// Ответ на HEAD: заголовки уходят сразу. Иначе сервер HTTP/3, не дождавшись тела, сам дописывает «content-length: 0»,
// которого в ответе веб-сервера нет
type headOnly struct{ http.ResponseWriter }

func (h headOnly) WriteHeader(code int) {
	h.ResponseWriter.WriteHeader(code)
	if f, ok := h.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
func (h headOnly) Unwrap() http.ResponseWriter { return h.ResponseWriter }

// Связь с входом XHTTP — своя на каждое соединение человека: в её начале идёт строка PROXY с его адресом,
// поэтому делить одну связь на разных людей нельзя (счёт устройств в админке идёт по адресу)
type upstream struct {
	once sync.Once
	t    *http2.Transport
	site sync.Once
	s    *http2.Transport
	sni  string // имя сайта из рукопожатия человека: с ним же идём к веб-серверу
	h2   bool   // соединение пришло на вход по TCP (от nginx или Reality на этой же машине)
	line string // строка PROXY с адресом человека, если она уже известна (вход по TCP)
}

func (u *upstream) proxyLine(remote, local net.Addr) string {
	if u.line != "" {
		return u.line
	}
	return proxyLine(remote, local)
}

// Связь с веб-сервером за страницей — тоже своя на соединение человека: в её начале его адрес
func (u *upstream) page(cfg *config, remote, local net.Addr) *http2.Transport {
	u.site.Do(func() {
		u.s = &http2.Transport{
			AllowHTTP: true,
			DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
				c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", cfg.PageSock)
				if err != nil {
					return nil, err
				}
				if _, err := c.Write([]byte(u.proxyLine(remote, local))); err != nil {
					c.Close()
					return nil, err
				}
				if !cfg.PageTLS {
					return c, nil
				}
				t := tls.Client(c, &tls.Config{ServerName: u.sni, InsecureSkipVerify: true, NextProtos: []string{"h2"}}) // свой сокет на этой же машине
				if err := t.HandshakeContext(ctx); err != nil {
					c.Close()
					return nil, err
				}
				return t, nil
			},
		}
	})
	return u.s
}

func (u *upstream) transport(cfg *config, remote, local net.Addr) *http2.Transport {
	u.once.Do(func() {
		network, addr, _ := strings.Cut(cfg.Tunnel, ":")
		u.t = &http2.Transport{
			AllowHTTP: true, // вход Xray на локальном сокете — HTTP/2 без TLS
			DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
				c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				if cfg.Proxy {
					if _, err := c.Write([]byte(u.proxyLine(remote, local))); err != nil {
						c.Close()
						return nil, err
					}
				}
				return c, nil
			},
		}
	})
	return u.t
}

func proxyLine(remote, local net.Addr) string {
	r, _ := remote.(*net.UDPAddr)
	l, _ := local.(*net.UDPAddr)
	if r == nil || l == nil || r.IP.To4() == nil {
		if r != nil && l != nil && r.IP.To4() == nil {
			lip := l.IP
			if lip.To4() != nil || lip.IsUnspecified() {
				lip = net.IPv6loopback
			}
			return fmt.Sprintf("PROXY TCP6 %s %s %d %d\r\n", r.IP, lip, r.Port, l.Port)
		}
		return "PROXY UNKNOWN\r\n"
	}
	lip := l.IP.To4()
	if lip == nil || lip.IsUnspecified() {
		lip = net.IPv4(127, 0, 0, 1)
	}
	return fmt.Sprintf("PROXY TCP4 %s %s %d %d\r\n", r.IP.To4(), lip, r.Port, l.Port)
}

func main() {
	file := flag.String("c", "gate.json", "файл настроек")
	caps := flag.Bool("caps", false, "напечатать, что умеет эта сборка")
	flag.Parse()
	if *caps { // 2 — набивка первых пакетов и вход по TCP; по этому числу агент ноды говорит серверу, что ворота свежие
		fmt.Println(2)
		return
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		log.Fatalf("настройки: %v", err)
	}
	cfg := &config{}
	if err := json.Unmarshal(raw, cfg); err != nil {
		log.Fatalf("настройки: %v", err)
	}
	if !strings.HasPrefix(cfg.Path, "/") || len(cfg.Path) < 5 || !strings.Contains(cfg.Tunnel, ":") {
		log.Fatal("настройки: нужен path вида /секрет и tunnel вида unix:путь или tcp:адрес")
	}
	page, err := url.Parse(cfg.Page)
	if cfg.PageSock == "" && (err != nil || page.Host == "") {
		log.Fatalf("настройки: page — адрес страницы сайта: %v", err)
	}
	quiet := log.New(io.Discard, "", 0) // обрыв со стороны человека — не событие, журнал им не засоряем
	certs := &certStore{cert: cfg.Cert, key: cfg.Key}
	if _, err := certs.get(nil); err != nil {
		log.Fatalf("сертификат: %v", err)
	}
	byName := map[string]*certStore{}
	for _, c := range cfg.Certs {
		s := &certStore{cert: c.Cert, key: c.Key}
		if _, err := s.get(nil); err != nil { // без него ворота работают под основным именем
			log.Printf("сертификат %s: %v", c.Name, err)
			continue
		}
		byName[strings.ToLower(c.Name)] = s
	}
	pick := func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if s := byName[strings.ToLower(h.ServerName)]; s != nil {
			return s.get(h)
		}
		return certs.get(h)
	}

	// страница для посторонних: тот же сайт, что по TCP; имя сайта в запросе не меняем
	toPage := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme, r.Out.URL.Host = page.Scheme, page.Host
			r.Out.URL.Path, r.Out.URL.RawPath = strings.TrimSuffix(page.Path, "/")+r.In.URL.Path, ""
			r.Out.Host = r.In.Host
			r.SetXForwarded()
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusBadGateway) },
		ErrorLog:     quiet,
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, _ := r.Context().Value(connKey{}).(*upstream)
		if r.URL.Path != cfg.Path && !strings.HasPrefix(r.URL.Path, cfg.Path+"/") {
			if u != nil && u.h2 { // на вход по TCP приходит только туннель
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if cfg.PageSock == "" || u == nil {
				toPage.ServeHTTP(w, r)
				return
			}
			remote, _ := net.ResolveUDPAddr("udp", r.RemoteAddr)
			local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
			scheme := "http"
			if cfg.PageTLS {
				scheme = "https"
			}
			site := &httputil.ReverseProxy{
				Rewrite: func(p *httputil.ProxyRequest) { // запрос уходит как пришёл: тот же путь, то же имя сайта, те же заголовки
					p.Out.URL.Scheme, p.Out.URL.Host = scheme, r.Host
					p.Out.Host = r.Host
				},
				Transport: u.page(cfg, remote, local),
				// веб-сервер оборвал запрос без ответа (так nginx по HTTP/2 поступает со слишком длинным адресом) — обрываем
				// и мы: своего ответа, непохожего на его, не сочиняем
				ErrorHandler: func(http.ResponseWriter, *http.Request, error) { panic(http.ErrAbortHandler) },
				ErrorLog:     quiet,
			}
			if r.Method == http.MethodHead {
				w = headOnly{w}
			}
			site.ServeHTTP(w, r)
			return
		}
		if u == nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		remote, _ := net.ResolveUDPAddr("udp", r.RemoteAddr)
		local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		// набивка первых пакетов (pad.go): клиент просит её заголовком; тело запроса тогда в рамках, и ответ отдаём в рамках
		padded := r.Header.Get("X-Pad") == "1"
		var body io.ReadCloser
		length := int64(-1)
		if padded && r.Body != nil && r.Body != http.NoBody {
			body = newPadReader(r.Body)
			if r.ContentLength > 0 { // запрос с одним пакетом: вход ждёт точную длину
				b, err := io.ReadAll(io.LimitReader(body, 2<<20))
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				body, length = io.NopCloser(bytes.NewReader(b)), int64(len(b))
			}
		}
		(&httputil.ReverseProxy{
			Rewrite: func(p *httputil.ProxyRequest) {
				p.Out.URL.Scheme, p.Out.URL.Host = "http", r.Host
				p.Out.Host = r.Host
				p.Out.Header.Del("X-Pad")
				if body != nil {
					p.Out.Body, p.Out.ContentLength = body, length
				}
				if u.h2 { // запрос от nginx на этой же машине: адрес человека в его заголовках, передаём как есть
					for _, k := range []string{"X-Real-Ip", "X-Forwarded-For"} {
						if v := r.Header.Values(k); len(v) > 0 {
							p.Out.Header[k] = v
						}
					}
					return
				}
				p.Out.Header.Del("X-Real-IP") // свой адрес человек назвать не может
				if cfg.RealIP && remote != nil {
					p.Out.Header.Set("X-Real-IP", remote.IP.String())
					// сам адрес Xray читает из X-Forwarded-For, а X-Real-IP для него — знак, что заголовкам можно верить
					p.Out.Header.Set("X-Forwarded-For", remote.IP.String())
				}
			},
			ModifyResponse: func(resp *http.Response) error {
				if !padded {
					resp.Header.Set("X-Pad", "1") // ворота умеют рамки: клиент начнёт просить их со следующего запроса
					return nil
				}
				resp.Header.Set("X-Pad", "2")
				resp.Header.Del("Content-Length")
				resp.Body, resp.ContentLength = newPadWriter(resp.Body), -1
				return nil
			},
			Transport:     u.transport(cfg, remote, local),
			FlushInterval: -1, // туннель: каждый кусок ответа уходит сразу
			ErrorHandler:  func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusBadGateway) },
			ErrorLog:      quiet,
		}).ServeHTTP(w, r)
	})

	if cfg.H2 != "" {
		go serveH2(cfg, handler)
	}
	udp, err := net.ListenPacket("udp", cfg.Listen)
	if err != nil {
		log.Fatalf("порт: %v", err)
	}
	// Идентификатор соединения сервера виден в каждом пакете: у quic-go он 4 байта, у nginx — 20. Ключ сброса нужен,
	// чтобы сервер, как nginx, объявлял в рукопожатии метку сброса соединения
	var resetKey quic.StatelessResetKey
	rand.Read(resetKey[:])
	ln, err := (&quic.Transport{Conn: udp, ConnectionIDLength: 20, StatelessResetKey: &resetKey}).ListenEarly(&tls.Config{GetCertificate: pick, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13}, &quic.Config{
		// что сервер объявляет о себе в рукопожатии — как у nginx с настройками по умолчанию (ngx_event_quic_transport.c,
		// ngx_http_v3_module.c): 128 потоков запросов, 3 служебных, окно потока 64 КБ, окно соединения — 131 поток по 64 КБ,
		// срок молчания равен keepalive_timeout. Окна дальше растут сами, на скорость это не влияет
		MaxIncomingStreams:             128,
		MaxIncomingUniStreams:          3,
		InitialStreamReceiveWindow:     65536,
		InitialConnectionReceiveWindow: 131 * 65536,
		MaxIdleTimeout:                 65 * time.Second,
	})
	if err != nil {
		log.Fatalf("QUIC: %v", err)
	}
	srv := &http3.Server{
		Handler: handler,
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			u := &upstream{sni: c.ConnectionState().TLS.ServerName}
			go func() { // человек ушёл — связи с Xray и веб-сервером закрыть
				<-c.Context().Done()
				if u.t != nil {
					u.t.CloseIdleConnections()
				}
				if u.s != nil {
					u.s.CloseIdleConnections()
				}
			}()
			return context.WithValue(context.WithValue(ctx, connKey{}, u), http.LocalAddrContextKey, c.LocalAddr())
		},
	}
	site := cfg.Page
	if cfg.PageSock != "" {
		site = "через " + cfg.PageSock
	}
	log.Printf("ворота слушают UDP %s, туннель %s → %s, страница %s", cfg.Listen, cfg.Path, cfg.Tunnel, site)
	lim := &limiter{by: map[string]int{}}
	for {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			if errors.Is(err, quic.ErrServerClosed) {
				log.Fatalf("приём: %v", err)
			}
			log.Printf("приём: %v", err) // сбой одного приёма — не повод ронять ворота со всеми соединениями
			time.Sleep(100 * time.Millisecond)
			continue
		}
		ip := ""
		if a, ok := conn.RemoteAddr().(*net.UDPAddr); ok {
			ip = a.IP.String()
		}
		if !lim.add(ip) {
			_ = conn.CloseWithError(0x107, "") // H3_EXCESSIVE_LOAD
			continue
		}
		congestion.UseBBR(conn) // как у входов Xray: на мобильной сети без него скорость падает
		go func() {
			defer lim.done(ip)
			_ = srv.ServeQUICConn(conn)
		}()
	}
}

// serveH2 — вход по TCP: HTTP/2 без TLS с локального сокета или порта
func serveH2(cfg *config, handler http.Handler) {
	network, addr, _ := strings.Cut(cfg.H2, ":")
	var ln net.Listener
	for i := 0; ; i++ { // порт может ещё держать Xray, который как раз перезапускается с новыми настройками
		if network == "unix" {
			os.Remove(addr)
		}
		var err error
		if ln, err = net.Listen(network, addr); err == nil {
			break
		}
		if i%30 == 0 {
			log.Printf("вход TCP %s: %v", cfg.H2, err)
		}
		time.Sleep(2 * time.Second)
	}
	if network == "unix" {
		os.Chmod(addr, 0o666)
	}
	log.Printf("ворота слушают TCP %s", cfg.H2)
	h2s := &http2.Server{}
	for {
		c, err := ln.Accept()
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go func() {
			defer c.Close()
			u := &upstream{h2: true, line: "PROXY UNKNOWN\r\n"}
			if cfg.H2Proxy {
				line, err := readProxyLine(c)
				if err != nil {
					return
				}
				u.line = line
			}
			defer func() {
				if u.t != nil {
					u.t.CloseIdleConnections()
				}
			}()
			h2s.ServeConn(c, &http2.ServeConnOpts{Context: context.WithValue(context.Background(), connKey{}, u), Handler: handler})
		}()
	}
}

// readProxyLine читает строку PROXY первой версии побайтно: за ней сразу идёт HTTP/2, лишнего прочитать нельзя
func readProxyLine(c net.Conn) (string, error) {
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer c.SetReadDeadline(time.Time{})
	b := make([]byte, 0, 108)
	one := make([]byte, 1)
	for len(b) < 108 {
		if _, err := io.ReadFull(c, one); err != nil {
			return "", err
		}
		b = append(b, one[0])
		if one[0] == '\n' {
			if !strings.HasPrefix(string(b), "PROXY ") {
				return "", errors.New("нет строки PROXY")
			}
			return string(b), nil
		}
	}
	return "", errors.New("строка PROXY слишком длинная")
}
