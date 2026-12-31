"""Domain lookups must not answer questions about the deployment's own network.

get_domain_info / get_domain_info_quick resolve through the deployment's resolver, which
on a home or office network also serves LAN names. A visitor asking /api/domain/analyze
about an internal name got its private address back as ip_address, plus its internal DNS
records. A name that resolves to a private address is now refused before any lookup, the
same rule email_service.is_enrichable_host applies to sender domains. An unresolvable name
is still looked up (an unregistered domain is a fair WHOIS question).

No network: getaddrinfo is faked and every lookup function is replaced by a recorder.
"""
import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import logging

logging.disable(logging.CRITICAL)

from app.services import domain_service  # noqa: E402
from app.utils.url_guard import is_internal_name  # noqa: E402

failures = []
cases = 0

ANSWERS = {'intranet.example': ['10.0.0.5'], 'mixed.example': ['93.184.216.34', '192.168.1.10'],
           'public.example': ['93.184.216.34']}


def check(condition, message):
    global cases
    cases += 1
    if not condition:
        failures.append(message)


def fake_getaddrinfo(host, *args, **kwargs):
    if host not in ANSWERS:
        raise socket.gaierror(socket.EAI_NONAME, 'Name or service not known')
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip, 0)) for ip in ANSWERS[host]]


def main():
    resolve = lambda host: [info[4][0] for info in fake_getaddrinfo(host)]  # noqa: E731
    for host, expected in [('intranet.example', True), ('mixed.example', True),
                           ('public.example', False), ('unregistered.example', False),
                           ('localhost', True), ('10.0.0.5', True), ('93.184.216.34', False)]:
        got = is_internal_name(host, resolver=resolve)
        check(got is expected, f'is_internal_name({host!r}) = {got}, expected {expected}')

    looked_up = []
    names = ('get_dns_records', 'get_ssl_info', 'get_whois_info', 'get_dmarc_record',
             'get_subdomains_crtsh', 'get_reverse_ip_domains')
    saved = {name: getattr(domain_service, name) for name in names}
    saved_gai = socket.getaddrinfo
    saved_ghbn = socket.gethostbyname
    for name in names:
        setattr(domain_service, name, lambda *a, _n=name, **k: looked_up.append(_n) or None)
    socket.getaddrinfo = fake_getaddrinfo
    socket.gethostbyname = lambda host: looked_up.append('gethostbyname') or ANSWERS[host][0]
    try:
        for fn in (domain_service.get_domain_info, domain_service.get_domain_info_quick):
            for host in ('intranet.example', 'mixed.example'):
                looked_up.clear()
                fn.cache_clear()
                result = fn(host)
                check(looked_up == [], f'{fn.__name__}({host!r}) still ran {looked_up}')
                check(result.get('ip_address') is None,
                      f'{fn.__name__}({host!r}) returned ip_address {result.get("ip_address")!r}')
            looked_up.clear()
            fn.cache_clear()
            fn('public.example')
            check('get_dns_records' in looked_up, f'{fn.__name__} skipped a public domain')
    finally:
        for name, value in saved.items():
            setattr(domain_service, name, value)
        socket.getaddrinfo = saved_gai
        socket.gethostbyname = saved_ghbn

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print(f'PASS: {cases} cases')


if __name__ == '__main__':
    main()
