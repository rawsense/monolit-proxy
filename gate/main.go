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
	"context"
	"crypto/tls"
	"encoding/json"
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
				if _, err := c.Write([]byte(proxyLine(remote, local))); err != nil {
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
					if _, err := c.Write([]byte(proxyLine(remote, local))); err != nil {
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
	flag.Parse()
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
		(&httputil.ReverseProxy{
			Rewrite: func(p *httputil.ProxyRequest) {
				p.Out.URL.Scheme, p.Out.URL.Host = "http", r.Host
				p.Out.Host = r.Host
				p.Out.Header.Del("X-Real-IP") // свой адрес человек назвать не может
				if cfg.RealIP && remote != nil {
					p.Out.Header.Set("X-Real-IP", remote.IP.String())
					// сам адрес Xray читает из X-Forwarded-For, а X-Real-IP для него — знак, что заголовкам можно верить
					p.Out.Header.Set("X-Forwarded-For", remote.IP.String())
				}
			},
			Transport:     u.transport(cfg, remote, local),
			FlushInterval: -1, // туннель: каждый кусок ответа уходит сразу
			ErrorHandler:  func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusBadGateway) },
			ErrorLog:      quiet,
		}).ServeHTTP(w, r)
	})

	udp, err := net.ListenPacket("udp", cfg.Listen)
	if err != nil {
		log.Fatalf("порт: %v", err)
	}
	ln, err := quic.ListenEarly(udp, &tls.Config{GetCertificate: pick, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13}, &quic.Config{})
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
	for {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			log.Fatalf("приём: %v", err)
		}
		congestion.UseBBR(conn) // как у входов Xray: на мобильной сети без него скорость падает
		go func() { _ = srv.ServeQUICConn(conn) }()
	}
}
