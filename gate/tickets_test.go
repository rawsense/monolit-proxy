package main

import (
	"net"
	"os"
	"testing"
	"time"
)

// Замер билетов на настоящем сервере: TICKET_HOST=quic.nginx.org:443 go test -run TestMeasureTickets
func TestMeasureTickets(t *testing.T) {
	addr := os.Getenv("TICKET_HOST")
	if addr == "" {
		t.Skip("TICKET_HOST не задан")
	}
	host, _, _ := net.SplitHostPort(addr)
	if n := os.Getenv("TICKET_NAME"); n != "" {
		host = n
	}
	p, err := measureTickets(func() (net.Conn, error) { return net.DialTimeout("tcp", addr, 5*time.Second) }, host)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s: %d за соединение, %d/%d байт (в пересчёте на SHA-256), срок %s", host, p.Count, p.Size[0], p.Size[1], p.Lifetime)
	if p.Count == 0 || p.Size[0] == 0 || p.Lifetime == 0 {
		t.Fatal("замер пустой")
	}
}
