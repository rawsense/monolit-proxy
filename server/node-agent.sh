#!/usr/bin/env bash
# Агент ноды monolit proxy. Раз в 30 секунд относит на основной сервер трафик людей и кто подключён,
# забирает оттуда конфиг Xray. Новый конфиг сначала проверяет сам Xray; не прошёл — остаётся прежний, ошибка уходит в админку.
# Если ноде в админке задан домен, агент сам выпускает сертификат и поднимает страницу-заглушку.
# Сюда никто не подключается: нода сама ходит на основной сервер, портов управления на ней нет.
. /etc/monolit-node.env
X=/usr/local/bin/xray
CFG=/usr/local/etc/xray/config.json
API=127.0.0.1:10085
DIR=/var/lib/monolit-node
LIB=/usr/local/lib/monolit-node
GEO=/usr/local/share/xray
mkdir -p "$DIR"
ERR=""
CERR=""
CTRY=0

# К основному серверу — через туннель Xray ноды (вход agent на 127.0.0.1:10086), как ходят люди: отдельный curl
# раз в 30 секунд к тому же адресу и порту, что и туннель, — примета (30.11.2026). Входа ещё нет (старый конфиг)
# или туннель не отвечает — напрямую, иначе нода со сломанным туннелем не получила бы исправленный конфиг
mcurl() {
  if grep -qsE '"tag": ?"agent"' "$CFG" && curl -x socks5h://127.0.0.1:10086 "$@"; then return 0; fi
  curl "$@"
}

# Сертификат для домена ноды: certbot сам отвечает на проверку на порту 80 и сам продлевает
cert() {
  local d=$1 now
  [ -s "/etc/letsencrypt/live/$d/fullchain.pem" ] && return 0
  now=$(date +%s); [ $((now - CTRY)) -lt 600 ] && return 1   # не чаще раза в 10 минут: у Let's Encrypt лимит на неудачи
  CTRY=$now
  if ! command -v certbot >/dev/null; then (apt-get update -y && apt-get install -y certbot) >"$DIR/certbot-install.log" 2>&1 || { CERR="certbot не установился"; return 1; }; fi
  # Xray должен читать ключ сертификата: как на основном сервере, запускаем его от root
  if [ ! -f /etc/systemd/system/xray.service.d/10-monolit-node.conf ]; then
    mkdir -p /etc/systemd/system/xray.service.d
    printf '[Service]\nUser=root\n' > /etc/systemd/system/xray.service.d/10-monolit-node.conf
    systemctl daemon-reload
  fi
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then ufw allow 80/tcp >/dev/null 2>&1; ufw allow 8443/tcp >/dev/null 2>&1; ufw allow 443/udp >/dev/null 2>&1; fi
  if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then for p in 80/tcp 8443/tcp 443/udp; do firewall-cmd --permanent --add-port=$p >/dev/null 2>&1; done; firewall-cmd --reload >/dev/null 2>&1; fi
  systemctl stop monolit-node-http >/dev/null 2>&1   # порт 80 на время проверки нужен certbot
  if OUT=$(certbot certonly --standalone --preferred-challenges http -d "$d" -n --agree-tos --register-unsafely-without-email --deploy-hook 'systemctl restart xray' 2>&1); then CERR=""; systemctl start monolit-node-http >/dev/null 2>&1; return 0; fi
  systemctl start monolit-node-http >/dev/null 2>&1
  CERR=$(printf %s "$OUT" | grep -v '^$' | tail -n 4)
  return 1
}

# Страница домена ноды: всё, что пришло не по VPN, пересылается на основной сервер — админка и подписки открываются
# по адресу ноды, когда адрес основного заблокирован. Основной не ответил — обычная с виду страница входа
MIRROR=0
page() {
  local u=/etc/systemd/system/monolit-node-page.service
  command -v python3 >/dev/null || return 0
  h2lib
  mkdir -p "$LIB/www"
  [ -s "$LIB/www/index.html" ] || mcurl -fsS -m 20 "$MN_URL/page.html" -o "$LIB/www/index.html" || return 0
  if [ ! -s "$LIB/mirror.py" ] || ! grep -qsF "mirror.py ${MN_URL%/s/_n} " "$u" || ! grep -qs H3_FLAG "$LIB/mirror.py"; then
    mcurl -fsS -m 20 "$MN_URL/mirror.py" -o "$DIR/mirror.new" && python3 -c "import ast,sys; ast.parse(open(sys.argv[1]).read())" "$DIR/mirror.new" 2>/dev/null || return 0
    install -m 644 "$DIR/mirror.new" "$LIB/mirror.py"
    cat > "$u" <<UNIT
[Unit]
Description=monolit proxy node page
After=network.target

[Service]
ExecStart=/usr/bin/env python3 $LIB/mirror.py ${MN_URL%/s/_n} $LIB/www/index.html 8081
Restart=always
RestartSec=5
User=nobody

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload; systemctl enable monolit-node-page >/dev/null 2>&1; systemctl restart monolit-node-page >/dev/null 2>&1
  fi
  [ "$(systemctl is-active monolit-node-page 2>/dev/null)" = active ] && MIRROR=1 || MIRROR=0
  H2=0
  [ "$MIRROR" = 1 ] && grep -qs H2C_PORT "$LIB/mirror.py" && python3 -c 'import h2.connection' 2>/dev/null && H2=1
  http80
}

# HTTP/2 страницы: пакет python3-h2 из Ubuntu. Ставится один раз, неудача — новая попытка через 6 часов.
# Поставился — страницу перезапустить: модуль она подхватывает при старте
H2=0
h2lib() {
  python3 -c 'import h2.connection' 2>/dev/null && return 0
  [ -n "$(find "$DIR/h2.try" -mmin -360 2>/dev/null)" ] && return 0
  touch "$DIR/h2.try"
  (timeout 300 apt-get update -y && DEBIAN_FRONTEND=noninteractive timeout 300 apt-get install -y python3-h2) >"$DIR/h2-install.log" 2>&1 || return 0
  systemctl restart monolit-node-page >/dev/null 2>&1
}

# Порт 80, как у обычного сайта: перевод на https. Молчащий порт 80 рядом с сайтом на 443 — примета (29.11.2026).
# Выпуск сертификата (cert) и его продление занимают порт 80 сами: хуки certbot останавливают и возвращают службу
http80() {
  local u=/etc/systemd/system/monolit-node-http.service
  grep -qs -- '--redirect' "$LIB/mirror.py" || return 0
  if [ ! -f "$u" ]; then
    cat > "$u" <<UNIT
[Unit]
Description=monolit proxy node http
After=network.target

[Service]
ExecStart=/usr/bin/env python3 $LIB/mirror.py --redirect 80
Restart=always
RestartSec=5
User=nobody
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
UNIT
    mkdir -p /etc/letsencrypt/renewal-hooks/pre /etc/letsencrypt/renewal-hooks/post
    printf '#!/bin/sh\nsystemctl stop monolit-node-http\n' > /etc/letsencrypt/renewal-hooks/pre/monolit-node-http
    printf '#!/bin/sh\nsystemctl start monolit-node-http\n' > /etc/letsencrypt/renewal-hooks/post/monolit-node-http
    chmod 755 /etc/letsencrypt/renewal-hooks/pre/monolit-node-http /etc/letsencrypt/renewal-hooks/post/monolit-node-http
    systemctl daemon-reload; systemctl enable monolit-node-http >/dev/null 2>&1
  fi
  [ "$(systemctl is-active monolit-node-http 2>/dev/null)" = active ] || systemctl restart monolit-node-http >/dev/null 2>&1
}

# Базы «какие сайты и адреса российские» нужны, когда нода выпускает российское напрямую. Раз в неделю берём свежие,
# проверяем их самим Xray и кладём на место; в работу они идут при следующем перезапуске Xray. Качаем в фоне: отчёты не ждут
geo() {
  local c="$CFG" t="$DIR/geo"
  [ -s "$DIR/cand.json" ] && c="$DIR/cand.json"
  grep -qs 'geosite:' "$c" || return 0
  [ -n "$(find "$GEO/geosite.dat" -mtime -7 2>/dev/null)" ] && return 0
  [ -n "$(find "$DIR/geo.try" -mmin -360 2>/dev/null)" ] && return 0
  touch "$DIR/geo.try"; mkdir -p "$t" "$GEO"
  (
    curl -fsSL -m 120 https://github.com/v2fly/geoip/releases/latest/download/geoip.dat -o "$t/geoip.dat" &&
    curl -fsSL -m 120 https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat -o "$t/geosite.dat" &&
    XRAY_LOCATION_ASSET="$t" "$X" run -test -c "$c" >/dev/null 2>&1 &&
    install -m 644 "$t/geoip.dat" "$t/geosite.dat" "$GEO/"
    rm -f "$t/geoip.dat" "$t/geosite.dat"
  ) >/dev/null 2>&1 &
}

# Ворота (Basalt): вход по HTTP/3 на UDP 443 ноды вместо Hysteria2 в Xray. Посторонним отдают страницу ноды, людей
# ведут во вход XHTTP Xray через его сокет. Основной сервер называет подпись ворот (сборка + настройки) последним
# словом ответа, «-» — ворота не нужны. Сборку и настройки нода качает через него же
GATE=0
ARCH=amd64; case "$(uname -m)" in aarch64|arm64) ARCH=arm64 ;; esac
GUNIT=/etc/systemd/system/monolit-node-gate.service
# выключить — до смены конфига Xray: иначе его Hysteria2 не займёт UDP 443, пока порт держат ворота
gate_off() {
  GATE=0
  [ -f "$GUNIT" ] || return 0
  if [ "$(systemctl is-enabled monolit-node-gate 2>/dev/null)" = enabled ] || [ "$(systemctl is-active monolit-node-gate 2>/dev/null)" = active ]; then
    systemctl disable --now monolit-node-gate >/dev/null 2>&1
  fi
  rm -f "$DIR/gate.sig"
}
# включить или обновить — после смены конфига Xray: порт к этому времени свободен
gate_on() {
  local want=$1
  if [ "$want" != "$(cat "$DIR/gate.sig" 2>/dev/null)" ]; then
    mcurl -fsS -m 120 "$MN_URL/gate-$ARCH" -o "$DIR/gate.new" || return 0
    mcurl -fsS -m 20 -H "x-node-key: $MN_KEY" "$MN_URL/gate.json" -o "$DIR/gate.json.new" || return 0
    head -c 4 "$DIR/gate.new" | grep -q ELF && grep -qs '"tunnel"' "$DIR/gate.json.new" || return 0
    install -m 755 "$DIR/gate.new" "$LIB/monolit-gate" && install -m 600 "$DIR/gate.json.new" "$LIB/gate.json" || return 0
    rm -f "$DIR/gate.new" "$DIR/gate.json.new"
    if [ ! -f "$GUNIT" ]; then
      cat > "$GUNIT" <<EOF
[Unit]
Description=monolit node gate (HTTP/3)
After=network-online.target xray.service
[Service]
ExecStart=$LIB/monolit-gate -c $LIB/gate.json
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
      systemctl daemon-reload
    fi
    systemctl enable monolit-node-gate >/dev/null 2>&1; systemctl restart monolit-node-gate >/dev/null 2>&1
    echo "$want" > "$DIR/gate.sig"
    sleep 1
  fi
  [ "$(systemctl is-active monolit-node-gate 2>/dev/null)" = active ] && GATE=1 || GATE=0
}
[ "$(systemctl is-active monolit-node-gate 2>/dev/null)" = active ] && GATE=1

# Служба Lave: свой вид пакетов у каждого человека. Это отдельный экземпляр Xray (сборка monolit) с одним входом;
# дальше людей ведут те же пути, что и Xray ноды. Основной сервер называет две подписи: сборки и настроек с запасами
# форм («- -» — служба не нужна). Сборку, настройки и запасы нода качает через него же
LAVE=0
LDIR=$LIB/lave
LUNIT=/etc/systemd/system/monolit-node-lave.service
LAPI=127.0.0.1:10087
fwudp() { # fwudp allow|delete ПОРТ
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    if [ "$1" = allow ]; then ufw allow "$2/udp" >/dev/null 2>&1; else ufw delete allow "$2/udp" >/dev/null 2>&1; fi
  elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    if [ "$1" = allow ]; then firewall-cmd --permanent --add-port="$2/udp" >/dev/null 2>&1; else firewall-cmd --permanent --remove-port="$2/udp" >/dev/null 2>&1; fi
    firewall-cmd --reload >/dev/null 2>&1
  fi
}
lave_off() {
  local was
  LAVE=0
  [ -f "$LUNIT" ] || return 0
  if [ "$(systemctl is-enabled monolit-node-lave 2>/dev/null)" = enabled ] || [ "$(systemctl is-active monolit-node-lave 2>/dev/null)" = active ]; then
    systemctl disable --now monolit-node-lave >/dev/null 2>&1
  fi
  was=$(cat "$DIR/lave.port" 2>/dev/null)
  case "$was" in ''|*[!0-9]*) ;; *) fwudp delete "$was"; rm -f "$DIR/lave.port" ;; esac
  rm -f "$DIR/lave.sig"
}
lave_on() {
  local bin=$1 want=$2 p was t="$DIR/lavetest"
  mkdir -p "$LDIR"
  if [ "$bin" != "$(cat "$DIR/lave.bin" 2>/dev/null)" ] || [ ! -x "$LDIR/monolit-lave" ]; then
    mcurl -fsS -m 600 "$MN_URL/lave-$ARCH" -o "$DIR/lave.new" || return 0
    head -c 4 "$DIR/lave.new" | grep -q ELF && [ "$(sha256sum "$DIR/lave.new" | cut -c1-16)" = "$bin" ] || { rm -f "$DIR/lave.new"; return 0; }
    install -m 755 "$DIR/lave.new" "$LDIR/monolit-lave" || return 0
    rm -f "$DIR/lave.new" "$DIR/lave.sig"; echo "$bin" > "$DIR/lave.bin"
  fi
  if [ "$want" != "$(cat "$DIR/lave.sig" 2>/dev/null)" ]; then
    mkdir -p "$t"
    mcurl -fsS -m 30 -H "x-node-key: $MN_KEY" "$MN_URL/lave.json" -o "$t/lave.json" || return 0
    mcurl -fsS -m 60 -H "x-node-key: $MN_KEY" "$MN_URL/lave-stocks.json" -o "$t/lave-stocks.json" || return 0
    # новые настройки сначала проверяет сама служба; не прошли — работает прежняя, ошибка остаётся в файле на ноде
    if ! (cd "$t" && XRAY_LOCATION_ASSET="$GEO" "$LDIR/monolit-lave" run -test -c lave.json) >"$DIR/lave.err" 2>&1; then return 0; fi
    install -m 600 "$t/lave.json" "$LDIR/lave.json" && install -m 600 "$t/lave-stocks.json" "$LDIR/lave-stocks.json" || return 0
    rm -rf "$t"
    if [ ! -f "$LUNIT" ]; then
      cat > "$LUNIT" <<EOF
[Unit]
Description=monolit node Lave
After=network-online.target
[Service]
WorkingDirectory=$LDIR
Environment=XRAY_LOCATION_ASSET=$GEO
ExecStart=$LDIR/monolit-lave run -c $LDIR/lave.json
Restart=always
RestartSec=3
LimitNOFILE=65536
[Install]
WantedBy=multi-user.target
EOF
      systemctl daemon-reload
    fi
    p=$(grep -o '"port": *[0-9]*' "$LDIR/lave.json" | head -1 | grep -o '[0-9]*$')
    was=$(cat "$DIR/lave.port" 2>/dev/null)
    if [ -n "$p" ] && [ "$p" != "$was" ]; then
      case "$was" in ''|*[!0-9]*) ;; *) fwudp delete "$was" ;; esac
      fwudp allow "$p"; echo "$p" > "$DIR/lave.port"
    fi
    systemctl enable monolit-node-lave >/dev/null 2>&1; systemctl restart monolit-node-lave >/dev/null 2>&1
    echo "$want" > "$DIR/lave.sig"
    sleep 1
  fi
  [ "$(systemctl is-active monolit-node-lave 2>/dev/null)" = active ] && LAVE=1 || LAVE=0
}
[ "$(systemctl is-active monolit-node-lave 2>/dev/null)" = active ] && LAVE=1

# Новая версия агента приходит с основного сервера: проверяем синтаксис и перезапускаемся
selfupdate() {
  local want=$1 have
  have=$(sha256sum "$LIB/agent.sh" | cut -c1-16)
  [ -z "$want" ] || [ "$want" = "$have" ] && return 0
  mcurl -fsS -m 20 "$MN_URL/agent.sh" -o "$DIR/agent.new" || return 0
  [ "$(sha256sum "$DIR/agent.new" | cut -c1-16)" = "$want" ] && bash -n "$DIR/agent.new" || return 0
  install -m 755 "$DIR/agent.new" "$LIB/agent.sh" && exec "$LIB/agent.sh"
}

# Адрес основного сервера может смениться (другой домен). Основной сервер заранее называет будущий адрес, агент помнит
# его как запасной: прежний перестал отвечать, а запасной отвечает — он становится основным. Без этого после смены
# домена нода оставалась на прежнем адресе без связи, пока на ней не запустят команду установки заново
ALT=$(cat "$DIR/url.alt" 2>/dev/null)
okurl() { case "$1" in https://*/s/_n) case "${1#https://}" in *[!a-z0-9./_-]*) return 1 ;; esac; return 0 ;; esac; return 1; }
set_url() {
  okurl "$1" || return 1
  sed -i "s|^MN_URL=.*|MN_URL=$1|" /etc/monolit-node.env || return 1
  MN_URL=$1
  [ "$ALT" = "$1" ] && { ALT=""; rm -f "$DIR/url.alt"; }
  return 0
}
# spool_merge: снимки счётчиков, накопленные без связи, складываются в один по людям, нулевые отбрасываются. Раньше
# каждый такт дописывал строку размером со всех людей (statsquery -reset обнуляет значения, но не убирает имена), за
# несколько минут без связи отчёт перерастал предел тела запроса, и нода больше не могла отчитаться (08.12.2026)
spool_merge() {
  awk '{
    s = $0
    while (match(s, /"name": *"[^"]*"[^}]*/)) {
      seg = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
      match(seg, /"name": *"[^"]*"/); nm = substr(seg, RSTART, RLENGTH); sub(/^"name": *"/, "", nm); sub(/"$/, "", nm)
      v = 0
      if (match(seg, /"value": *"?[0-9]+/)) { vs = substr(seg, RSTART, RLENGTH); sub(/^"value": *"?/, "", vs); v = vs + 0 }
      if (!(nm in sum)) order[++n] = nm
      sum[nm] += v
    }
  } END {
    out = ""
    for (i = 1; i <= n; i++) if (sum[order[i]] > 0) out = out (out == "" ? "" : ",") "{\"name\":\"" order[i] "\",\"value\":" sprintf("%.0f", sum[order[i]]) "}"
    if (out != "") print "{\"stat\":[" out "]}"
  }' "$DIR/spool" > "$DIR/spool.tmp" && mv "$DIR/spool.tmp" "$DIR/spool"
}
sync_to() { printf %s "$BODY" > "$DIR/body"; mcurl -fsS -m 25 -X POST -H "x-node-key: $MN_KEY" -H 'content-type: application/json' --data-binary @"$DIR/body" "$1/sync" -o "$DIR/resp" 2>"$DIR/curl.err"; }

DOM=$(cat "$DIR/domain" 2>/dev/null || echo -)
while true; do
  SIG=$(cat "$DIR/sig" 2>/dev/null || echo -)
  # трафик копится в файле, пока основной сервер его не принял: связь пропала — ничего не теряется
  S=$(timeout 10 "$X" api statsquery --server=$API -pattern 'user>>>mp-' -reset 2>/dev/null | tr -d '\n')
  case "$S" in \{*\}) [ "$S" != "{}" ] && echo "$S" >> "$DIR/spool" ;; esac
  if [ "$LAVE" = 1 ]; then   # трафик людей, пришедших по Lave: у службы свой счёт
    S=$(timeout 10 "$LDIR/monolit-lave" api statsquery --server=$LAPI -pattern 'user>>>mp-' -reset 2>/dev/null | tr -d '\n')
    case "$S" in \{*\}) [ "$S" != "{}" ] && echo "$S" >> "$DIR/spool" ;; esac
  fi
  [ -s "$DIR/spool" ] && spool_merge
  STATS=$(paste -sd, "$DIR/spool" 2>/dev/null)
  IPS=""
  for n in $(timeout 10 "$X" api statsgetallonlineusers --server=$API 2>/dev/null | grep -o 'mp-[0-9][0-9-]*' | sort -u); do
    r=$(timeout 10 "$X" api statsonlineiplist --server=$API -email "$n" 2>/dev/null | tr -d '\n')
    case "$r" in \{*\}) IPS="$IPS${IPS:+,}\"$n\":$r" ;; esac
  done
  if [ "$LAVE" = 1 ]; then
    for n in $(timeout 10 "$LDIR/monolit-lave" api statsgetallonlineusers --server=$LAPI 2>/dev/null | grep -o 'mp-[0-9][0-9-]*' | sort -u); do
      r=$(timeout 10 "$LDIR/monolit-lave" api statsonlineiplist --server=$LAPI -email "$n" 2>/dev/null | tr -d '\n')
      case "$r" in \{*\}) IPS="$IPS${IPS:+,}\"$n\":$r" ;; esac
    done
  fi
  VER=$("$X" version 2>/dev/null | head -1 | awk '{print $2}')
  LOAD=$(cut -d' ' -f1 /proc/loadavg)
  ACTIVE=$(systemctl is-active xray 2>/dev/null)
  # Hysteria2 включён — страница ноды объявляет HTTP/3 (Alt-Svc). Ей самой конфиг Xray не прочитать, ставим метку
  if grep -qs '"protocol": *"hysteria"' "$CFG" || [ "$GATE" = 1 ]; then : > "$LIB/h3"; else rm -f "$LIB/h3"; fi
  # свой адрес: отчёт идёт через туннель, по адресу запроса основной сервер ноду больше не узнает
  MYIP=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)
  CERT=""
  if [ "$DOM" != "-" ]; then cert "$DOM" && { CERT=$DOM; page; }; fi
  SENT=$LAVE
  # что умеют ворота этой ноды: сборка отвечает числом (2 — набивка первых пакетов и вход по TCP), старая молчит
  GCAP=0
  [ "$GATE" = 1 ] && GCAP=$("$LIB/monolit-gate" -caps 2>/dev/null | tr -dc 0-9 | head -c 3)
  BODY="{\"v\":6,\"gate\":$GATE,\"gcap\":${GCAP:-0},\"lave\":$LAVE,\"arch\":\"$ARCH\",\"ip\":\"$MYIP\",\"url\":\"$MN_URL\",\"mirror\":$MIRROR,\"h2\":$H2,\"sig\":\"$SIG\",\"xray\":\"$VER\",\"load\":\"$LOAD\",\"active\":\"$ACTIVE\",\"err\":\"$(printf %s "$ERR" | base64 -w0)\",\"cert\":\"$CERT\",\"cert_err\":\"$(printf %s "$CERR" | base64 -w0)\",\"stats\":[$STATS],\"ips\":{$IPS}}"
  USED=""
  if sync_to "$MN_URL"; then USED=$MN_URL
  elif [ -n "$ALT" ] && okurl "$ALT" && sync_to "$ALT"; then USED=$ALT; fi
  if [ -n "$USED" ]; then
    : > "$DIR/spool"
    read -r NEW NDOM ASIG CUR NEXT GSIG LBIN LSIG _ < <(head -n 1 "$DIR/resp" | tr -d '\r')
    case "${GSIG:--}" in *[!a-f0-9]*|"") GSIG=- ;; esac
    case "${LBIN:--}" in *[!a-f0-9]*|"") LBIN=- ;; esac
    case "${LSIG:--}" in *[!a-f0-9]*|"") LSIG=- ;; esac
    [ "$GSIG" = "-" ] && gate_off
    { [ "$LBIN" = "-" ] || [ "$LSIG" = "-" ]; } && lave_off
    # прежний адрес не ответил, запасной ответил: основной сервер переехал
    [ "$USED" != "$MN_URL" ] && set_url "$USED"
    # сервер называет себя иначе, чем мы к нему ходим (домен сменили, прежний оставили запасным): перейти, если новый отвечает
    if okurl "${CUR:-}" && [ "$CUR" != "$MN_URL" ] && mcurl -fsS -m 10 -o /dev/null "$CUR/page.html"; then set_url "$CUR"; fi
    # будущий адрес (домен меняют прямо сейчас) — запомнить запасным
    if okurl "${NEXT:-}" && [ "$NEXT" != "$MN_URL" ] && [ "$NEXT" != "$ALT" ]; then ALT=$NEXT; echo "$ALT" > "$DIR/url.alt"; fi
    case "${NDOM:--}" in *[!a-z0-9.-]*) NDOM=- ;; esac
    if [ "${NDOM:--}" != "$DOM" ]; then DOM=${NDOM:--}; echo "$DOM" > "$DIR/domain"; CTRY=0; CERR=""; fi
    if [ -n "$NEW" ] && [ "$NEW" != "$SIG" ] && [ "$(wc -c < "$DIR/resp")" -gt 60 ]; then
      tail -n +2 "$DIR/resp" > "$DIR/cand.json"
      if OUT=$("$X" run -test -c "$DIR/cand.json" 2>&1); then
        install -m 644 "$DIR/cand.json" "$CFG"
        systemctl restart xray
        echo "$NEW" > "$DIR/sig"
        ERR=""
      else
        ERR=$(printf %s "$OUT" | tail -n 3)
      fi
    fi
    [ "$GSIG" != "-" ] && gate_on "$GSIG"
    [ "$LBIN" != "-" ] && [ "$LSIG" != "-" ] && lave_on "$LBIN" "$LSIG"
    geo
    selfupdate "${ASIG:-}"
  fi
  # служба Lave только что запустилась или остановилась: основной сервер узнаёт об этом сразу, а не через полминуты
  if [ "$LAVE" != "$SENT" ]; then sleep 2; else sleep 30; fi
done
