package quic

import "github.com/apernet/quic-go/internal/handshake"

// TicketProfile (monolit) — что выдаёт соседний nginx на имени сайта: сколько билетов возобновления сессии, какой
// длины и на какой срок. Сервер выдаёт такие же
type TicketProfile = handshake.TicketProfile

// SetTicketProfile задаёт, откуда сервер берёт замер для имени сайта. Без него или при ответе false билеты идут по
// правилу, снятому с большинства серверов nginx
func SetTicketProfile(f func(serverName string) (TicketProfile, bool)) {
	handshake.TicketProfileFor = f
}
