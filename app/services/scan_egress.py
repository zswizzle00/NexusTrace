"""Loopback forward proxy that every connection of the scanner's Chromium goes through.

**Why.** The fetch guard in scan_service validates each request URL, but the connection
is made later by someone else, who resolves the name again: Chromium for subresources,
Playwright's Node side for the document requests it fetches with ``route.fetch``. A
short-TTL record can answer a public address to the guard and a private one to the
connection. Reproduced against a real Chromium: an ``<iframe>`` whose host passed the
guard was fetched from a loopback listener, and its status landed in the report.

Behind this proxy Chromium and Playwright resolve nothing themselves. Each CONNECT
tunnel or plain-HTTP request is dialed with ``url_guard.connect_checked``, which resolves
once and connects only to an address it approved, so the address that was judged is the
address that is dialed. This also covers what the per-request guard cannot see: a
subresource's redirect hops, and anything else Chromium opens on its own.

Chromium sends loopback hosts direct, around any proxy, unless launched with
``--proxy-bypass-list=<-loopback>``; ``LAUNCH_ARGS`` carries that flag.

One proxy per scan, bound to 127.0.0.1 on an ephemeral port, stopped with the browser.
"""

import logging
import select
import socket
import socketserver
import threading
from urllib.parse import urlsplit

from ..utils.url_guard import UnsafeURLError, connect_checked

logger = logging.getLogger(__name__)

# Without this Chromium connects to localhost / 127.0.0.1 / [::1] directly, bypassing the
# proxy and so the check.
LAUNCH_ARGS = ('--proxy-bypass-list=<-loopback>',)

MAX_HEAD_BYTES = 64 * 1024
CONNECT_TIMEOUT = 10
IDLE_TIMEOUT = 30
_CHUNK = 65536
# Hop-by-hop headers dropped from a forwarded plain-HTTP request; Connection: close is
# added instead so one client connection carries exactly one request.
_HOP_HEADERS = frozenset({'connection', 'keep-alive', 'proxy-connection',
                          'proxy-authorization', 'te', 'upgrade'})


def _split_host_port(authority, default_port):
    """``host:port`` / ``[v6]:port`` / ``host`` -> (host, port). Raises ValueError."""
    authority = authority.strip()
    if authority.startswith('['):
        end = authority.index(']')
        host, rest = authority[1:end], authority[end + 1:]
        port = int(rest[1:]) if rest.startswith(':') else default_port
    elif authority.count(':') == 1:
        host, _, port_text = authority.partition(':')
        port = int(port_text)
    else:
        host, port = authority, default_port
    if not host or not 0 < port < 65536:
        raise ValueError(f'bad authority {authority!r}')
    return host, port


def _read_head(sock):
    """Bytes up to and including the blank line, plus anything read past it."""
    data = b''
    while b'\r\n\r\n' not in data:
        if len(data) > MAX_HEAD_BYTES:
            raise ValueError('request head too large')
        chunk = sock.recv(_CHUNK)
        if not chunk:
            raise ValueError('connection closed before the request head')
        data += chunk
    head, _, rest = data.partition(b'\r\n\r\n')
    return head + b'\r\n\r\n', rest


def _close_header_rewrite(head):
    """Replace hop-by-hop headers in a response head with ``Connection: close``."""
    lines = head[:-4].split(b'\r\n')
    kept = [lines[0]] + [
        line for line in lines[1:]
        if line.split(b':', 1)[0].strip().lower().decode('latin-1') not in _HOP_HEADERS
    ]
    return b'\r\n'.join(kept + [b'Connection: close']) + b'\r\n\r\n'


def _pipe(client, upstream, rewrite_response_head=False):
    """Copy both ways until either side closes or both are idle for IDLE_TIMEOUT."""
    sockets = [client, upstream]
    pending_head = b'' if rewrite_response_head else None
    while True:
        readable, _, errored = select.select(sockets, [], sockets, IDLE_TIMEOUT)
        if errored or not readable:
            return
        for sock in readable:
            try:
                data = sock.recv(_CHUNK)
            except OSError:
                return
            if not data:
                if pending_head:
                    client.sendall(pending_head)
                return
            if sock is upstream:
                if pending_head is not None:
                    pending_head += data
                    if b'\r\n\r\n' in pending_head:
                        head, _, rest = pending_head.partition(b'\r\n\r\n')
                        client.sendall(_close_header_rewrite(head + b'\r\n\r\n') + rest)
                        pending_head = None
                    elif len(pending_head) > MAX_HEAD_BYTES:
                        client.sendall(pending_head)
                        pending_head = None
                    continue
                client.sendall(data)
            else:
                upstream.sendall(data)


class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        client.settimeout(IDLE_TIMEOUT)
        try:
            head, rest = _read_head(client)
            request_line, _, header_block = head[:-4].partition(b'\r\n')
            method, target, version = request_line.decode('latin-1').split(' ', 2)
        except (ValueError, OSError, UnicodeDecodeError):
            self._reply(client, 400, 'Bad Request')
            return

        try:
            if method.upper() == 'CONNECT':
                host, port = _split_host_port(target, 443)
                path_line = None
            else:
                parts = urlsplit(target)
                if parts.scheme.lower() != 'http' or not parts.hostname:
                    raise ValueError(f'unsupported proxy target {target!r}')
                host = parts.hostname
                port = parts.port or 80
                path = parts.path or '/'
                if parts.query:
                    path = f'{path}?{parts.query}'
                path_line = f'{method} {path} {version}'.encode('latin-1')
        except ValueError:
            self._reply(client, 400, 'Bad Request')
            return

        try:
            upstream = connect_checked(host, port, CONNECT_TIMEOUT)
        except UnsafeURLError as exc:
            self.server.report_block(target, str(exc))
            self._reply(client, 403, 'Forbidden')
            return
        except OSError:
            self._reply(client, 502, 'Bad Gateway')
            return

        with upstream:
            upstream.settimeout(IDLE_TIMEOUT)
            try:
                if path_line is None:
                    client.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
                    if rest:
                        upstream.sendall(rest)
                    _pipe(client, upstream)
                else:
                    headers = [
                        line for line in header_block.split(b'\r\n')
                        if line and line.split(b':', 1)[0].strip().lower().decode('latin-1')
                        not in _HOP_HEADERS
                    ]
                    upstream.sendall(b'\r\n'.join([path_line, *headers, b'Connection: close'])
                                     + b'\r\n\r\n' + rest)
                    _pipe(client, upstream, rewrite_response_head=True)
            except OSError:
                pass

    @staticmethod
    def _reply(client, status, reason):
        try:
            client.sendall(f'HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\n'
                           f'Connection: close\r\n\r\n'.encode('ascii'))
        except OSError:
            pass


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = False
    block_on_close = False

    def __init__(self, on_block):
        super().__init__(('127.0.0.1', 0), _Handler)
        self._on_block = on_block

    def report_block(self, target, reason):
        logger.warning('Scanner egress refused %s: %s', target[:200], reason)
        if self._on_block is not None:
            try:
                self._on_block(target, reason)
            except Exception:  # noqa: BLE001 - reporting must never break the proxy
                logger.debug('egress block callback failed', exc_info=True)


class EgressProxy:
    """``with EgressProxy(on_block) as proxy:`` then launch Chromium with
    ``proxy={'server': proxy.server}`` and ``args=[..., *LAUNCH_ARGS]``.
    ``on_block(target, reason)`` is called from proxy threads for each refused dial."""

    def __init__(self, on_block=None):
        self._server = _Server(on_block)
        self._thread = None

    @property
    def server(self):
        host, port = self._server.server_address[:2]
        return f'http://{host}:{port}'

    def start(self):
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        kwargs={'poll_interval': 0.2},
                                        name='scan-egress', daemon=True)
        self._thread.start()
        return self

    def stop(self):
        try:
            self._server.shutdown()
        finally:
            self._server.server_close()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()
        return False
