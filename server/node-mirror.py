#!/usr/bin/env python3
# Страница ноды monolit proxy. Всё, что приходит на домен ноды не по VPN, она пересылает на основной сервер:
# так админка и страницы подписок открываются по адресу ноды, когда адрес основного сервера заблокирован.
# Основной сервер не ответил — посторонний видит обычную с виду страницу входа из файла.
#   node-mirror.py https://основной.домен /путь/к/index.html [порт]
#   node-mirror.py --redirect 80   — порт 80: на https, как обычный сайт (молчащий порт 80 у «сайта» — примета, 29.11.2026)
# Рядом с портом страницы (порт+1) — та же страница по HTTP/2 (h2c), если есть пакет python3-h2: сайт, который
# в 2026 году не умеет HTTP/2, отличается от настоящего nginx уже на рукопожатии (30.11.2026)
import http.client
import os
import socketserver
import ssl
import sys
import threading
import time
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

REDIRECT = len(sys.argv) > 1 and sys.argv[1] == '--redirect'
UP = urlsplit('' if REDIRECT else sys.argv[1])
PAGE = '' if REDIRECT else sys.argv[2]
PORT = int(sys.argv[2]) if REDIRECT else int(sys.argv[3]) if len(sys.argv) > 3 else 8081
H2C_PORT = PORT + 1
MAX_BODY = 64 * 1024 * 1024   # файл бэкапа при восстановлении
HOP = {'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailers', 'transfer-encoding', 'upgrade', 'content-length', 'host'}
CTX = ssl.create_default_context()
AGENT_PROXY = ('127.0.0.1', 10086)   # вход agent в конфиге ноды (AGENT_PORT в nodes.mjs): socks и HTTP CONNECT
# Метку ставит агент ноды (он root), когда в конфиге Xray есть вход Hysteria2. Сам конфиг страница прочитать
# не может: она работает от nobody, а папка Xray закрыта (в 1.11.9 читала конфиг и заголовок не появлялся)
H3_FLAG = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'h3')
ALT_SVC = 'h3=":443"; ma=86400'   # как в документации nginx
_alt = [0.0, False]


def alt_svc():
    """Объявлять ли HTTP/3 (заголовок Alt-Svc): только когда на ноде есть вход Hysteria2 на UDP 443. Браузер идёт
    на сайт по QUIC после такого заголовка; сайт без него, на который ходят по QUIC, — несостыковка (30.11.2026).
    Заголовок основного сервера сюда не годится: у него свой Hysteria2, у ноды свой. Метку смотрим раз в 15 с"""
    now = time.monotonic()
    if _alt[0] == 0.0 or now - _alt[0] > 15:
        _alt[0] = now
        _alt[1] = os.path.exists(H3_FLAG)
    return [('Alt-Svc', ALT_SVC)] if _alt[1] else []


def page():
    try:
        with open(PAGE, 'rb') as f:
            body = f.read()
    except OSError:
        body = b''
    return 200, [('Content-Type', 'text/html; charset=utf-8'), ('Cache-Control', 'no-store')] + alt_svc(), body


def upstream():
    """Соединение с основным сервером: через туннель Xray ноды (вход agent, HTTP CONNECT), как ходят люди. Напрямую Python
    виден сразу: ClientHello 517 байт без ALPN с российского сервера на тот же адрес, что и туннель (30.11.2026).
    Туннеля нет или он не довёл рукопожатие — напрямую: страница и админка через ноду не должны пропадать"""
    try:
        c = http.client.HTTPSConnection(*AGENT_PROXY, timeout=20, context=CTX)
        c.set_tunnel(UP.hostname, UP.port or 443)
        c.connect()
        c.sock.settimeout(120)   # проверка доступности идёт до минуты
        return c
    except Exception:
        c = http.client.HTTPSConnection(UP.hostname, UP.port or 443, timeout=120, context=CTX)
        c.connect()
        return c


def respond(method, path, headers, body):
    """Ответ на запрос к странице: (код, заголовки без Date/Server/Content-Length, тело). headers — [(имя, значение)]"""
    out = {k: v for k, v in headers if k.lower() not in HOP and not k.startswith(':')}
    out['Host'] = UP.hostname
    try:
        c = upstream()
        c.request(method, path, body=body or None, headers=out)
        r = c.getresponse()
        data = r.read()
        c.close()
    except Exception:
        # основной сервер не ответил. Браузеру — страница входа; запросу админки — честная ошибка, а не страница
        # с кодом 200, которую интерфейс пытался бы разобрать как ответ
        accept = next((v for k, v in headers if k.lower() == 'accept'), '')
        if method not in ('GET', 'HEAD') or 'json' in accept or '/api/' in path:
            return 502, [('Content-Type', 'application/json; charset=utf-8')] + alt_svc(), '{"error":"Основной сервер не отвечает"}'.encode()
        return page()
    return r.status, [(k, v) for k, v in r.getheaders() if k.lower() not in HOP and k.lower() not in ('date', 'server', 'alt-svc')] + alt_svc(), data


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'nginx'
    sys_version = ''

    def version_string(self):   # «nginx», без пробела в конце, как у настоящего
        return 'nginx'

    def log_message(self, *a):
        pass

    def relay(self):
        try:
            n = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            n = 0
        if n > MAX_BODY:
            self.send_error(413)
            return
        body = self.rfile.read(n) if n else None
        status, headers, data = respond(self.command, self.path, list(self.headers.items()), body)
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(data)

    do_GET = do_HEAD = do_POST = do_PATCH = do_PUT = do_DELETE = relay


# HTTP/2 без шифрования: TLS снимает Xray ноды и отдаёт сюда соединения, договорившиеся о h2.
# Первые кадры — как у nginx: SETTINGS 128 / 65536 / 16777215 и прибавка окна соединения до 2^31-1
NGINX_SETTINGS = bytes.fromhex('000012040000000000' '000300000080' '000400010000' '000500ffffff')
NGINX_WINDOW = 2147418112


class H2Conn:
    def __init__(self, sock):
        import h2.config, h2.connection, h2.settings
        self.s = sock
        self.cv = threading.Condition()
        self.conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False, header_encoding='utf-8'))
        S = h2.settings.SettingCodes
        self.conn.local_settings = h2.settings.Settings(client=False, initial_values={
            S.MAX_CONCURRENT_STREAMS: 128, S.INITIAL_WINDOW_SIZE: 65536, S.MAX_FRAME_SIZE: 16777215})
        self.streams, self.dead = {}, False

    def flush(self):
        data = self.conn.data_to_send()
        if data:
            self.s.sendall(data)

    def run(self):
        import h2.events as E
        with self.cv:
            self.conn.initiate_connection()
            self.conn.data_to_send()   # свои SETTINGS h2 собирает иначе, чем nginx: шлём кадр nginx
            self.s.sendall(NGINX_SETTINGS)
            self.conn.increment_flow_control_window(NGINX_WINDOW)
            self.flush()
        try:
            while True:
                d = self.s.recv(65536)
                if not d:
                    break
                with self.cv:
                    for e in self.conn.receive_data(d):
                        if isinstance(e, E.RequestReceived):
                            self.streams[e.stream_id] = {'h': list(e.headers), 'b': [], 'n': 0}
                        elif isinstance(e, E.DataReceived):
                            st = self.streams.get(e.stream_id)
                            if st is not None:
                                st['n'] += len(e.data)
                                if st['n'] > MAX_BODY:
                                    self.conn.reset_stream(e.stream_id)
                                    self.streams.pop(e.stream_id, None)
                                else:
                                    st['b'].append(e.data)
                            self.conn.acknowledge_received_data(e.flow_controlled_length, e.stream_id)
                        elif isinstance(e, E.StreamEnded):
                            st = self.streams.get(e.stream_id)
                            if st is not None:
                                threading.Thread(target=self.answer, args=(e.stream_id, st), daemon=True).start()
                        elif isinstance(e, E.StreamReset):
                            self.streams.pop(e.stream_id, None)
                        elif isinstance(e, E.ConnectionTerminated):
                            raise ConnectionError
                    self.flush()
                    self.cv.notify_all()
        except Exception:
            pass
        finally:
            with self.cv:
                self.dead = True
                self.cv.notify_all()
            try:
                self.s.close()
            except OSError:
                pass

    def answer(self, sid, st):
        h = dict(st['h'])
        method, path = h.get(':method', 'GET'), h.get(':path', '/')
        status, headers, data = respond(method, path, st['h'], b''.join(st['b']))
        if method == 'HEAD':
            data = b''
        try:
            with self.cv:
                if self.dead or sid not in self.streams:
                    return
                self.conn.send_headers(sid, [(':status', str(status)), ('server', 'nginx'), ('date', formatdate(usegmt=True))]
                                       + [(k.lower(), v) for k, v in headers] + [('content-length', str(len(data)))])
                self.flush()
                o = 0
                while o < len(data):
                    while not self.dead and sid in self.streams and self.conn.local_flow_control_window(sid) <= 0:
                        self.cv.wait(30)
                    if self.dead or sid not in self.streams:
                        return
                    n = min(self.conn.local_flow_control_window(sid), self.conn.max_outbound_frame_size, len(data) - o)
                    self.conn.send_data(sid, data[o:o + n])
                    o += n
                    self.flush()
                self.conn.end_stream(sid)   # как nginx: пустой DATA с концом потока
                self.streams.pop(sid, None)
                self.flush()
        except Exception:
            pass


class H2Handler(socketserver.BaseRequestHandler):
    def handle(self):
        H2Conn(self.request).run()


class H2Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def h2_ok():
    try:
        import h2.connection  # noqa: F401
        return True
    except ImportError:
        return False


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
    if h2_ok():
        threading.Thread(target=H2Server(('127.0.0.1', H2C_PORT), H2Handler).serve_forever, daemon=True).start()
    ThreadingHTTPServer(('127.0.0.1', PORT), Handler).serve_forever()
