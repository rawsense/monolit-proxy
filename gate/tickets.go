package main

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/apernet/quic-go"
)

// Билеты возобновления сессии ворота выдают такие же, как веб-сервер рядом: столько же, той же длины, на тот же срок.
// У nginx это зависит от сборки и настроек (ssl_session_timeout, ssl_session_tickets, версия OpenSSL), поэтому ворота
// не гадают, а сами подключаются к его входу TLS и смотрят, что он выдал. Замер — по имени сайта: от длины имени
// зависит длина билета. Имя, которого ещё не мерили, первый раз получает билеты по общему правилу, а замер идёт
// в фоне; раз в час он повторяется

type ticketBook struct {
	dial func() (net.Conn, error)
	mu   sync.Mutex
	by   map[string]*ticketEntry
}

type ticketEntry struct {
	p    quic.TicketProfile
	ok   bool
	at   time.Time
	busy bool
}

const ticketNames = 256 // имён в памяти: посторонний может назвать любое

func (b *ticketBook) get(name string) (quic.TicketProfile, bool) {
	name = strings.ToLower(name)
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.by[name]
	if e == nil {
		if len(b.by) >= ticketNames {
			return quic.TicketProfile{}, false
		}
		e = &ticketEntry{}
		b.by[name] = e
	}
	fresh := time.Hour
	if !e.ok {
		fresh = time.Minute
	}
	if !e.busy && time.Since(e.at) > fresh {
		e.busy = true
		go b.measure(name, e)
	}
	return e.p, e.ok
}

func (b *ticketBook) measure(name string, e *ticketEntry) {
	p, err := measureTickets(b.dial, name)
	b.mu.Lock()
	defer b.mu.Unlock()
	first := e.at.IsZero()
	e.busy, e.at = false, time.Now()
	if err != nil {
		if first {
			log.Printf("билеты сессии для «%s» с веб-сервера не сняты, идут по общему правилу: %v", name, err)
		}
		return
	}
	if !e.ok || e.p != p {
		log.Printf("билеты сессии для «%s» как у веб-сервера: %d за соединение, %d/%d байт, срок %s", name, p.Count, p.Size[0], p.Size[1], p.Lifetime)
	}
	e.p, e.ok = p, true
}

type ticketTap struct{ got []*tls.ClientSessionState }

func (t *ticketTap) Get(string) (*tls.ClientSessionState, bool) { return nil, false }
func (t *ticketTap) Put(_ string, s *tls.ClientSessionState) {
	if s != nil {
		t.got = append(t.got, s)
	}
}

// measureTickets подключается к веб-серверу несколько раз и записывает, сколько билетов он выдаёт, какой длины и на
// какой срок. Длина билета у OpenSSL бывает двух видов — смотря по старшему биту случайной «добавки к возрасту»;
// соединения повторяются, пока не встретятся оба
func measureTickets(dial func() (net.Conn, error), name string) (quic.TicketProfile, error) {
	var p quic.TicketProfile
	seen := [2]bool{}
	for try := 0; try < 8 && !(seen[0] && seen[1]); try++ {
		got, suite, err := ticketsOnce(dial, name)
		if err != nil {
			return p, err
		}
		if try == 0 {
			p.Count = len(got)
		} else if len(got) != p.Count {
			return p, errors.New("число билетов меняется от соединения к соединению")
		}
		if p.Count == 0 {
			return p, nil
		}
		for _, s := range got {
			ticket, st, err := s.ResumptionState()
			if err != nil {
				return p, err
			}
			// запись клиента о сессии: время создания на пятом байте, в хвосте — срок годности (8) и добавка к возрасту (4)
			raw, err := st.Bytes()
			if err != nil || len(raw) < 25 {
				return p, errors.New("запись о сессии не разобрана")
			}
			life := time.Duration(binary.BigEndian.Uint64(raw[len(raw)-12:])-binary.BigEndian.Uint64(raw[5:])) * time.Second
			if life <= 0 || life > 7*24*time.Hour {
				return p, errors.New("срок билета не разобран")
			}
			// срок отсчитан от начала рукопожатия, а билет пришёл чуть позже: из нескольких замеров верен меньший
			if p.Lifetime == 0 || life < p.Lifetime {
				p.Lifetime = life
			}
			size := len(ticket)
			if suite == tls.TLS_AES_256_GCM_SHA384 { // в записи хэш на 16 байт длиннее; храним длину для SHA-256
				size -= 16
			}
			bit := raw[len(raw)-4] >> 7
			if seen[bit] && p.Size[bit] != size {
				return p, errors.New("длина билета меняется от соединения к соединению")
			}
			p.Size[bit], seen[bit] = size, true
		}
	}
	if !seen[0] {
		p.Size[0] = p.Size[1]
	}
	if !seen[1] {
		p.Size[1] = p.Size[0]
	}
	return p, nil
}

func ticketsOnce(dial func() (net.Conn, error), name string) ([]*tls.ClientSessionState, uint16, error) {
	c, err := dial()
	if err != nil {
		return nil, 0, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	tap := &ticketTap{}
	t := tls.Client(c, &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS13, ClientSessionCache: tap}) // свой сокет на этой же машине
	if err := t.Handshake(); err != nil {
		return nil, 0, err
	}
	// билеты идут сразу за рукопожатием, клиент разбирает их при чтении. За ними сервер шлёт свои настройки HTTP/2:
	// дочитали до них — значит, билеты уже получены все
	if _, err := t.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")); err != nil {
		return nil, 0, err
	}
	if _, err := t.Read(make([]byte, 9)); err != nil {
		return nil, 0, err
	}
	return tap.got, t.ConnectionState().CipherSuite, nil
}

// ticketsFromSite включает замер, если страница сайта идёт через вход TLS веб-сервера. names — имена сайта, известные
// заранее: их меряем сразу, чтобы и первое соединение получило верные билеты
func ticketsFromSite(cfg *config, names []string) {
	if cfg.PageSock == "" || !cfg.PageTLS {
		return
	}
	b := &ticketBook{by: map[string]*ticketEntry{}, dial: func() (net.Conn, error) {
		c, err := net.DialTimeout("unix", cfg.PageSock, 3*time.Second)
		if err != nil {
			return nil, err
		}
		if _, err := c.Write([]byte("PROXY UNKNOWN\r\n")); err != nil {
			c.Close()
			return nil, err
		}
		return c, nil
	}}
	quic.SetTicketProfile(b.get)
	for _, n := range names {
		if n != "" && !strings.Contains(n, "*") {
			b.get(n)
		}
	}
}
