"""DNS rebinding: the address that passed url_guard must be the address that is dialed.

validate_target() resolves a name to judge it. safe_fetch (through urllib3), get_ssl_info
and the scanner's TLS inspection used to resolve it a second time to connect, so a
short-TTL record could answer a public address to the check and 127.0.0.1 to the
connection. Reproduced: safe_fetch returned a loopback listener's page and analyze_url its
<title>. Every one of them now connects through url_guard.connect_checked.

No network: socket.getaddrinfo is replaced by a resolver that answers a public address
first and loopback after that, and every connect() is recorded and refused.
"""
import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import logging

logging.disable(logging.CRITICAL)

from app.services import domain_service, scan_service, url_service  # noqa: E402
from app.utils.url_guard import UnsafeURLError, checked_addresses  # noqa: E402

failures = []
cases = 0

REBIND = 'rebind.example'
PUBLIC_IP = '93.184.216.34'


def case(condition, message):
    global cases
    cases += 1
    if not condition:
        failures.append(message)


class Rebinder:
    """getaddrinfo for REBIND: the first answer is public, every later one is loopback."""

    def __init__(self, real):
        self.real = real
        self.calls = 0

    def __call__(self, host, *args, **kwargs):
        if host != REBIND:
            return self.real(host, *args, **kwargs)
        self.calls += 1
        ip = PUBLIC_IP if self.calls == 1 else '127.0.0.1'
        port = args[0] if args and args[0] else 0
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip, int(port)))]


class Dialled:
    """Records every connect() and refuses it, so nothing leaves the process."""

    def __init__(self):
        self.addresses = []

    def connect(self, sock, address):
        self.addresses.append(address)
        raise ConnectionRefusedError('no network in this test')


def patched(fn):
    real_getaddrinfo = socket.getaddrinfo
    real_connect = socket.socket.connect
    dialled = Dialled()
    socket.getaddrinfo = Rebinder(real_getaddrinfo)
    socket.socket.connect = lambda sock, address: dialled.connect(sock, address)
    try:
        return fn(), dialled
    finally:
        socket.getaddrinfo = real_getaddrinfo
        socket.socket.connect = real_connect


def loopback_dialled(dialled):
    return [a for a in dialled.addresses if str(a[0]).startswith('127.')]


def main():
    # checked_addresses: the decision itself.
    for host, answers, ok, note in [
        ('example.com', [PUBLIC_IP], True, 'public answer'),
        ('example.com', [PUBLIC_IP, '10.0.0.5'], False, 'one private answer poisons the host'),
        ('example.com', ['::ffff:127.0.0.1'], False, 'v4-mapped loopback'),
        ('example.com', [], False, 'no answers'),
        ('localhost', [PUBLIC_IP], False, 'blocked name, whatever it resolves to'),
        ('127.0.0.1', [], False, 'loopback literal'),
        ('[::1]', [], False, 'bracketed v6 loopback literal'),
        (PUBLIC_IP, [], True, 'public literal needs no DNS'),
    ]:
        try:
            got = checked_addresses(host, resolver=lambda _h, a=answers: a)
            case(ok, f'checked_addresses({host!r}, {answers}) allowed {got}  [{note}]')
        except UnsafeURLError:
            case(not ok, f'checked_addresses({host!r}, {answers}) refused  [{note}]')

    # safe_fetch: the second resolution must never be dialed.
    def fetch():
        try:
            url_service.safe_fetch(f'http://{REBIND}:8080/')
            return 'fetched'
        except UnsafeURLError:
            return 'refused'
        except Exception as exc:  # noqa: BLE001 - any other outcome is reported below
            return f'{type(exc).__name__}: {exc}'

    outcome, dialled = patched(fetch)
    case(outcome == 'refused', f'safe_fetch on a rebinding host gave {outcome!r}')
    case(not loopback_dialled(dialled), f'safe_fetch dialed loopback: {dialled.addresses}')

    # get_ssl_info: same pattern over a raw TLS socket.
    domain_service.get_ssl_info.cache_clear()
    outcome, dialled = patched(lambda: domain_service.get_ssl_info(REBIND))
    case(outcome is None, f'get_ssl_info on a rebinding host gave {outcome!r}')
    case(not loopback_dialled(dialled), f'get_ssl_info dialed loopback: {dialled.addresses}')

    # inspect_certificate: called for a host the scan already vetted.
    def inspect():
        socket.getaddrinfo(REBIND, 443)  # the scan's own guard lookup, answered public
        return scan_service.inspect_certificate(REBIND)

    outcome, dialled = patched(inspect)
    case(outcome is None, f'inspect_certificate on a rebinding host gave {outcome!r}')
    case(not loopback_dialled(dialled),
         f'inspect_certificate dialed loopback: {dialled.addresses}')

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print(f'PASS: {cases} DNS pinning cases')


if __name__ == '__main__':
    main()
