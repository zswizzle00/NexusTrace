"""The scanner's egress proxy (app/services/scan_egress.py).

Reproduced before the fix against a real Chromium: an <iframe> whose host passed the fetch
guard was fetched by Playwright's route.fetch from a loopback listener, because the guard
and the connection resolved the name separately (DNS rebinding); and a subresource whose
302 pointed at a private address was followed with no check on the second hop. Behind the
proxy both were refused at connect time.

Everything here runs on 127.0.0.1 listeners this test starts. url_guard refuses loopback,
so the "allowed" cases widen it for 127.0.0.1 alone while the "blocked" cases use the
stock guard.
"""
import os
import socket
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import logging

logging.disable(logging.CRITICAL)

from app.services import scan_egress  # noqa: E402
from app.services.scan_egress import EgressProxy, _close_header_rewrite, _split_host_port  # noqa: E402
from app.utils import url_guard  # noqa: E402

failures = []
cases = 0


def case(condition, message):
    global cases
    cases += 1
    if not condition:
        failures.append(message)


class Origin:
    """A one-shot-per-connection origin on 127.0.0.1: answers any request with a fixed
    response (keep-alive, so the proxy must add Connection: close), or echoes for CONNECT
    tunnels when ``echo`` is set."""

    def __init__(self, echo=False):
        self.sock = socket.socket()
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.echo = echo
        self.requests = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                try:
                    data = conn.recv(65536)
                    self.requests.append(data)
                    if self.echo:
                        conn.sendall(b'echo:' + data)
                    else:
                        conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\n'
                                     b'Connection: keep-alive\r\n\r\nhello')
                except OSError:
                    pass

    def close(self):
        self.sock.close()


def through(proxy, raw, read_until_close=True):
    host, port = proxy.server.rsplit(':', 1)
    with socket.create_connection((host.split('//')[1], int(port)), timeout=5) as sock:
        sock.sendall(raw)
        data = b''
        while True:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
            if not read_until_close and b'\r\n\r\n' in data:
                break
        return data


def allow_loopback_one():
    original = url_guard._blocked_ip
    url_guard._blocked_ip = lambda ip: False if str(ip) == '127.0.0.1' else original(ip)
    return original


def main():
    case(_split_host_port('example.com:8443', 443) == ('example.com', 8443), 'host:port')
    case(_split_host_port('[::1]:443', 80) == ('::1', 443), '[v6]:port')
    case(_split_host_port('example.com', 80) == ('example.com', 80), 'default port')
    head = _close_header_rewrite(b'HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n'
                                 b'Keep-Alive: timeout=5\r\nX-A: 1\r\n\r\n')
    case(b'keep-alive' not in head.lower() and head.endswith(b'Connection: close\r\n\r\n')
         and b'X-A: 1' in head, f'response head rewrite: {head!r}')
    case('--proxy-bypass-list=<-loopback>' in scan_egress.LAUNCH_ARGS,
         'Chromium would send loopback around the proxy')

    blocks = []
    origin = Origin()
    echo = Origin(echo=True)
    with EgressProxy(lambda target, reason: blocks.append(target)) as proxy:
        case(proxy.server.startswith('http://127.0.0.1:'), f'proxy not on loopback: {proxy.server}')

        # Stock guard: loopback, private and metadata targets are refused, nothing dialed.
        for raw in (f'CONNECT 127.0.0.1:{echo.port} HTTP/1.1\r\nHost: x\r\n\r\n'.encode(),
                    f'GET http://127.0.0.1:{origin.port}/ HTTP/1.1\r\nHost: x\r\n\r\n'.encode(),
                    b'CONNECT [::1]:443 HTTP/1.1\r\n\r\n',
                    b'GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\n\r\n',
                    b'CONNECT localhost:443 HTTP/1.1\r\n\r\n'):
            reply = through(proxy, raw)
            case(reply.startswith(b'HTTP/1.1 403'), f'{raw[:60]!r} was not refused: {reply[:60]!r}')
        case(len(blocks) == 5, f'expected 5 block reports, got {blocks}')
        case(origin.requests == [] and echo.requests == [],
             'a refused target was dialed anyway')

        # Rebinding: the name is resolved once, by the proxy, and the address that passed
        # is the one dialed. getaddrinfo answers public first, loopback after.
        real_getaddrinfo = socket.getaddrinfo
        real_create = socket.create_connection
        calls = {'n': 0}
        dialled = []

        def rebinding(host, *args, **kwargs):
            if host != 'rebind.example':
                return real_getaddrinfo(host, *args, **kwargs)
            calls['n'] += 1
            ip = '93.184.216.34' if calls['n'] == 1 else '127.0.0.1'
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip, 0))]

        def refuse(address, *args, **kwargs):
            if address[0] != '127.0.0.1' or address[1] != int(proxy.server.rsplit(':', 1)[1]):
                dialled.append(address)
                raise ConnectionRefusedError('no network in this test')
            return real_create(address, *args, **kwargs)

        socket.getaddrinfo = rebinding
        socket.create_connection = refuse
        try:
            reply = through(proxy, f'GET http://rebind.example:{origin.port}/ HTTP/1.1\r\n\r\n'.encode())
        finally:
            socket.getaddrinfo = real_getaddrinfo
            socket.create_connection = real_create
        case(dialled == [('93.184.216.34', origin.port)],
             f'rebinding name dialed {dialled}, expected only the judged public address')
        case(origin.requests == [], 'the rebinding name reached the loopback origin')
        case(reply.startswith(b'HTTP/1.1 502'), f'failed dial answered {reply[:40]!r}')

        # Allowed targets are forwarded: origin-form request line, hop headers replaced,
        # and the response closes the client connection.
        original = allow_loopback_one()
        try:
            reply = through(proxy, (f'GET http://127.0.0.1:{origin.port}/a?b=1 HTTP/1.1\r\n'
                                    f'Host: 127.0.0.1:{origin.port}\r\nProxy-Connection: keep-alive\r\n'
                                    f'Proxy-Authorization: x\r\n\r\n').encode())
            case(reply.endswith(b'hello') and b'Connection: close' in reply
                 and b'keep-alive' not in reply.lower(), f'forwarded reply: {reply!r}')
            sent = origin.requests[-1] if origin.requests else b''
            case(sent.startswith(b'GET /a?b=1 HTTP/1.1\r\n'), f'request line sent: {sent[:40]!r}')
            case(b'proxy-' not in sent.lower() and b'Connection: close' in sent,
                 f'hop headers forwarded: {sent!r}')

            reply = through(proxy, (f'CONNECT 127.0.0.1:{echo.port} HTTP/1.1\r\n\r\n'
                                    'ping').encode())
            case(reply.startswith(b'HTTP/1.1 200') and reply.endswith(b'echo:ping'),
                 f'CONNECT tunnel reply: {reply!r}')
        finally:
            url_guard._blocked_ip = original

        # Garbage never reaches a dial.
        reply = through(proxy, b'NONSENSE\r\n\r\n')
        case(reply.startswith(b'HTTP/1.1 400'), f'garbage answered {reply[:40]!r}')
        reply = through(proxy, b'GET ftp://example.com/ HTTP/1.1\r\n\r\n')
        case(reply.startswith(b'HTTP/1.1 400'), f'ftp target answered {reply[:40]!r}')

    origin.close()
    echo.close()

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print(f'PASS: {cases} egress proxy cases')


if __name__ == '__main__':
    main()
