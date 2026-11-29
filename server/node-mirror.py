#!/usr/bin/env python3
# Страница ноды monolit proxy. Всё, что приходит на домен ноды не по VPN, она пересылает на основной сервер:
# так админка и страницы подписок открываются по адресу ноды, когда адрес основного сервера заблокирован.
# Основной сервер не ответил — посторонний видит обычную с виду страницу входа из файла.
#   node-mirror.py https://основной.домен /путь/к/index.html [порт]
#   node-mirror.py --redirect 80   — порт 80: на https, как обычный сайт (молчащий порт 80 у «сайта» — примета, 29.11.2026)
import http.client
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

REDIRECT = len(sys.argv) > 1 and sys.argv[1] == '--redirect'
UP = urlsplit('' if REDIRECT else sys.argv[1])
PAGE = '' if REDIRECT else sys.argv[2]
PORT = int(sys.argv[2]) if REDIRECT else int(sys.argv[3]) if len(sys.argv) > 3 else 8081
MAX_BODY = 64 * 1024 * 1024   # файл бэкапа при восстановлении
HOP = {'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailers', 'transfer-encoding', 'upgrade', 'content-length', 'host'}
CTX = ssl.create_default_context()


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'nginx'
    sys_version = ''

    def version_string(self):   # «nginx», без пробела в конце, как у настоящего
        return 'nginx'

    def log_message(self, *a):
        pass

    def page(self):
        try:
            with open(PAGE, 'rb') as f:
                body = f.read()
        except OSError:
            body = b''
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def relay(self):
        try:
            n = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            n = 0
        if n > MAX_BODY:
            self.send_error(413)
            return
        body = self.rfile.read(n) if n else None
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
        headers['Host'] = UP.hostname
        try:
            c = http.client.HTTPSConnection(UP.hostname, UP.port or 443, timeout=120, context=CTX)   # проверка доступности идёт до минуты
            c.request(self.command, self.path, body=body, headers=headers)
            r = c.getresponse()
            data = r.read()
        except Exception:
            # основной сервер не ответил. Браузеру — страница входа; запросу админки — честная ошибка, а не страница
            # с кодом 200, которую интерфейс пытался бы разобрать как ответ
            if self.command not in ('GET', 'HEAD') or 'json' in (self.headers.get('Accept') or '') or '/api/' in self.path:
                self.send_response(502)
                self.send_header('Content-Type', 'application/json; charset=utf-8')
                body = '{"error":"Основной сервер не отвечает"}'.encode()
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                if self.command != 'HEAD':
                    self.wfile.write(body)
                return
            self.page()
            return
        self.send_response(r.status)
        for k, v in r.getheaders():
            if k.lower() not in HOP and k.lower() not in ('date', 'server'):
                self.send_header(k, v)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(data)
        c.close()

    do_GET = do_HEAD = do_POST = do_PATCH = do_PUT = do_DELETE = relay


# Ответ как у nginx с «return 301 https://$host$request_uri»
REDIR_BODY = (b'<html>\r\n<head><title>301 Moved Permanently</title></head>\r\n<body>\r\n'
              b'<center><h1>301 Moved Permanently</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n')
BAD_HOST = set('/\\ \r\n')


class Redirect(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'nginx'
    sys_version = ''

    def version_string(self):   # «nginx», без пробела в конце, как у настоящего
        return 'nginx'

    def log_message(self, *a):
        pass

    def go(self):
        host = (self.headers.get('Host') or '').split(':')[0]
        if not host or BAD_HOST & set(host):
            self.close_connection = True
            return
        self.send_response(301)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(REDIR_BODY)))
        self.send_header('Location', 'https://' + host + (self.path if self.path.startswith('/') else '/'))
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(REDIR_BODY)

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = go


if __name__ == '__main__':
    if REDIRECT:
        ThreadingHTTPServer(('0.0.0.0', PORT), Redirect).serve_forever()
    ThreadingHTTPServer(('127.0.0.1', PORT), Handler).serve_forever()
