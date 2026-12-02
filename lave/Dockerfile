# monolit proxy: сервер Lave — устройство AmneziaWG со слоем формы. Собирается на сервере из исходников рядом.
# Ключ и людей админка задаёт через сокет настройки устройства, запасы форм кладёт файлами в общую папку.
FROM golang:1.25-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /laved ./cmd/laved

FROM alpine:3.20
RUN apk add --no-cache iproute2 iptables
COPY --from=build /laved /usr/bin/laved
COPY start.sh /start.sh
ENTRYPOINT ["/bin/sh", "/start.sh"]
