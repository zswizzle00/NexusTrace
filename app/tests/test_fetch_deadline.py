"""safe_fetch must give up on a slow server, not just a silent one.

requests' timeout applies to each socket read, so a server that sends one byte every
second never trips it: a fetch was still reading after 40 s with 5 MB to go, holding a
request thread (gunicorn has eight). Dripping the headers instead of the body did the
same. safe_fetch now shuts its sockets down at a whole-fetch deadline and raises
requests.Timeout.

Runs against drip servers on 127.0.0.1 this test starts; url_guard is widened for
127.0.0.1 alone so the fetch is allowed to reach them.
"""
import os
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import logging

logging.disable(logging.CRITICAL)

import requests  # noqa: E402

from app.services import url_service  # noqa: E402
from app.utils import url_guard  # noqa: E402

failures = []
cases = 0
stop = threading.Event()


def check(condition, message):
    global cases
    cases += 1
    if not condition:
        failures.append(message)


def drip_server(mode):
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(4)

    def drip(conn):
        with conn:
            try:
                conn.recv(4096)
                if mode == 'body':
                    conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n'
                                 b'Content-Length: 100000\r\n\r\n')
                else:
                    conn.sendall(b'HTTP/1.1 200 OK\r\n')
                while not stop.wait(0.5):
                    conn.sendall(b'a' if mode == 'body' else b'X-Slow: 1\r\n')
            except OSError:
                pass

    def serve():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=drip, args=(conn,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return listener


def main():
    original = url_guard._blocked_ip
    url_guard._blocked_ip = lambda ip: False if str(ip) == '127.0.0.1' else original(ip)
    listeners = []
    try:
        for mode in ('body', 'headers'):
            listener = drip_server(mode)
            listeners.append(listener)
            url = f'http://127.0.0.1:{listener.getsockname()[1]}/'
            start = time.monotonic()
            try:
                url_service.safe_fetch(url, deadline=2)
                outcome = 'returned'
            except requests.Timeout:
                outcome = 'timeout'
            except Exception as exc:  # noqa: BLE001 - reported below
                outcome = f'{type(exc).__name__}: {exc}'
            took = time.monotonic() - start
            check(outcome == 'timeout', f'{mode} drip ended with {outcome!r}')
            check(took < 6, f'{mode} drip held the fetch for {took:.1f}s past a 2 s deadline')
        check(url_service.MAX_FETCH_SECONDS <= 60,
              f'default deadline is {url_service.MAX_FETCH_SECONDS}s')
    finally:
        url_guard._blocked_ip = original
        stop.set()
        for listener in listeners:
            listener.close()

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print(f'PASS: {cases} cases')


if __name__ == '__main__':
    main()
