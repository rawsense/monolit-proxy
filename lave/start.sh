#!/bin/sh
# Запуск Lave в контейнере monolit-lave. Устройство lave0 поднимается пустым: ключ, порт и людей задаёт админка через
# сокет /var/run/amneziawg/lave0.sock, запасы форм лежат в /var/run/amneziawg/stocks (папка смонтирована с хоста).
set -e
NET=${LAVE_NET:-10.14.0.0/16}
ADDR=${LAVE_ADDR:-10.14.0.1/16}

mkdir -p /var/run/amneziawg/stocks
rm -f /var/run/amneziawg/lave0.sock
ip link del lave0 2>/dev/null || true

rule() { t=$1; shift; iptables -t "$t" -C "$@" 2>/dev/null || iptables -t "$t" -A "$@"; }
# люди из VPN не видят друг друга и частные сети за сервером — как правило geoip:private в Xray
rule filter FORWARD -i lave0 -o lave0 -j DROP
for priv in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10; do rule filter FORWARD -i lave0 -d "$priv" -j DROP; done
rule filter FORWARD -i lave0 -j ACCEPT
rule filter FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT
rule nat POSTROUTING -s "$NET" -o eth0 -j MASQUERADE
rule mangle FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

# адрес и включение — когда демон создаст устройство
(
  i=0
  while [ $i -lt 50 ] && ! ip link show lave0 >/dev/null 2>&1; do i=$((i + 1)); sleep 0.2; done
  ip address add "$ADDR" dev lave0
  ip link set mtu 1360 up dev lave0
) &

export LAVE_STOCKS=/var/run/amneziawg/stocks
exec laved lave0
