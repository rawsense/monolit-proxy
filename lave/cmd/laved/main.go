//go:build linux

// laved — сервер Lave: устройство AmneziaWG со слоем формы. Запускается как amneziawg-go в переднем плане:
//
//	laved ИМЯ_УСТРОЙСТВА
//
// Ключи и людей задаёт админка через обычный сокет настройки устройства (/var/run/amneziawg/ИМЯ.sock).
// Запасы форм людей лежат файлами ВЛАДЕЛЕЦ.json в папке LAVE_STOCKS (по умолчанию /etc/lave/stocks);
// папку демон перечитывает сам, когда в ней что-то поменялось (проверка раз в две секунды), и по SIGHUP.
package main

import (
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/ipc"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/unix"

	"monolit/lave"
	"monolit/lave/lavebind"
)

// MTU туннеля: потолок пакета на проводе 1420 минус шапка формы, мета и обёртка WireGuard.
const mtu = 1360

func loadStocks(dir string, ix *lave.Index, log *device.Logger) {
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	stocks := map[string]*lave.Stock{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			log.Errorf("запас %s не прочитан: %v", f, err)
			continue
		}
		s, err := lave.ParseStock(data)
		if err != nil {
			log.Errorf("запас %s не разобран: %v", f, err)
			continue
		}
		stocks[strings.TrimSuffix(filepath.Base(f), ".json")] = s
	}
	for _, owner := range ix.Replace(stocks) {
		log.Errorf("запас %s пропущен: начало пакета совпало с чужой формой", owner)
	}
	log.Verbosef("запасов форм: %d", len(stocks))
}

// stamp — отпечаток папки запасов: имена, размеры и время правки файлов.
func stamp(dir string) string {
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	var b strings.Builder
	for _, f := range files {
		if st, err := os.Stat(f); err == nil {
			fmt.Fprintf(&b, "%s %d %d;", f, st.Size(), st.ModTime().UnixNano())
		}
	}
	return b.String()
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintf(os.Stderr, "Запуск: %s ИМЯ_УСТРОЙСТВА\n", os.Args[0])
		os.Exit(2)
	}
	name := os.Args[1]
	level := device.LogLevelError
	if v := os.Getenv("LOG_LEVEL"); v == "verbose" || v == "debug" {
		level = device.LogLevelVerbose
	}
	log := device.NewLogger(level, fmt.Sprintf("(%s) ", name))
	dir := os.Getenv("LAVE_STOCKS")
	if dir == "" {
		dir = "/etc/lave/stocks"
	}

	tdev, err := tun.CreateTUN(name, mtu)
	if err != nil {
		log.Errorf("устройство не создано: %v", err)
		os.Exit(1)
	}
	fileUAPI, err := ipc.UAPIOpen(name)
	if err != nil {
		log.Errorf("сокет настройки не открыт: %v", err)
		os.Exit(1)
	}

	ix := lave.NewIndex()
	loadStocks(dir, ix, log)
	dev := device.NewDevice(tdev, lavebind.NewServer(conn.NewStdNetBind(), ix), log)
	// вместо добивки содержимого до 16 байт — ровно байт: иначе размеры пакетов данных кратны 16
	if err := dev.IpcSet("content_padding_addition=1-1\n"); err != nil {
		log.Errorf("настройка добивки не принята: %v", err)
		os.Exit(1)
	}

	uapi, err := ipc.UAPIListen(name, fileUAPI)
	if err != nil {
		log.Errorf("сокет настройки не слушается: %v", err)
		os.Exit(1)
	}
	errs := make(chan error, 1)
	go func() {
		for {
			c, err := uapi.Accept()
			if err != nil {
				errs <- err
				return
			}
			go dev.IpcHandle(c)
		}
	}()

	term, hup := make(chan os.Signal, 1), make(chan os.Signal, 1)
	signal.Notify(term, unix.SIGTERM, os.Interrupt)
	signal.Notify(hup, unix.SIGHUP)
	tick, seen := time.NewTicker(2*time.Second), stamp(dir)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			if now := stamp(dir); now != seen {
				seen = now
				loadStocks(dir, ix, log)
			}
			continue
		case <-hup:
			seen = stamp(dir)
			loadStocks(dir, ix, log)
			continue
		case <-term:
		case <-errs:
		case <-dev.Wait():
		}
		break
	}
	uapi.Close()
	dev.Close()
}
