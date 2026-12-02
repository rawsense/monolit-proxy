# monolit proxy: Node без зависимостей. Xray, его конфиг и база монтируются с хоста (см. install.sh)
FROM node:24-alpine
WORKDIR /app
COPY server /app/server
COPY ui/dist /app/ui
COPY VERSION /app/VERSION
# сборки ворот (Basalt) и службы Lave: их кладёт install.sh из выпуска; в исходниках папка пустая
COPY gate-bin /app/gate
ENV MP_UI=/app/ui MP_DATA=/data
CMD ["node", "/app/server/main.mjs"]
