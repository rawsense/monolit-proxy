package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// Человек ушёл, пока его поток к Xray ещё догорал: ворота зовут CloseIdleConnections, но соединение в этот миг
// занято и пропускается. Без срока простоя оно оставалось навсегда — на second за 8 часов 678 соединений к входу
// XHTTP, по одному на каждую завершённую сессию (08.12.2026). Теперь оно закрывается, когда поток кончился
func TestUpstreamClosesAfterBusyExit(t *testing.T) {
	old := upstreamIdle
	upstreamIdle = 300 * time.Millisecond
	defer func() { upstreamIdle = old }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var open atomic.Int32
	h2s := &http2.Server{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			open.Add(1)
			go func() {
				defer open.Add(-1)
				defer c.Close()
				h2s.ServeConn(c, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					<-r.Context().Done()
					time.Sleep(100 * time.Millisecond) // поток догорает уже после ухода человека
				})})
			}()
		}
	}()

	u := &upstream{}
	tr := u.transport(&config{Tunnel: "tcp:" + ln.Addr().String()}, nil, nil, false)
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://x/tunnel", nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	go io.Copy(io.Discard, resp.Body)
	cancel()      // человек ушёл
	u.closeIdle() // ворота закрывают связи сразу, поток ещё занят
	deadline := time.Now().Add(3 * time.Second)
	for open.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := open.Load(); n > 0 {
		t.Fatalf("соединение к Xray осталось открытым после ухода человека (%d)", n)
	}
}
