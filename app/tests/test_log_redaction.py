"""Provider keys must never reach the log.

A requests exception's text carries the full URL, and several providers take their key
as a query parameter (VPNapi ?key=, IPinfo ?token=, IP2Location ?key=), so a timeout
logged as `logger.error(f"... failed: {e}")` wrote the key into the log and on to Splunk.
Found by a hostile-input sweep with upstream timeouts mocked. No network: the
transport is replaced and raises.
"""
import io
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

VPN_KEY = 'vpnkey-1234567890abcdef'
os.environ['VPNAPI_KEY'] = VPN_KEY
os.environ['SOME_OTHER_TOKEN'] = 'tok-abcdef0123456789'

import requests

from app import create_app
from app.utils.logging import REDACTED, RedactSecrets

failures = []
cases = 0


def check(condition, message):
    global cases
    cases += 1
    if not condition:
        failures.append(message)


def main():
    create_app()
    root = logging.getLogger()
    stream = io.StringIO()
    handlers = [h for h in root.handlers if isinstance(h, logging.StreamHandler)]
    check(handlers, 'the root logger has no stream handler')
    check(all(any(isinstance(f, RedactSecrets) for f in h.filters) for h in root.handlers),
          'a root handler is missing the redaction filter')
    saved = [(h, h.stream) for h in handlers if hasattr(h, 'stream')]
    for h, _ in saved:
        h.setStream(stream)

    def timeout(self, request, **kwargs):
        raise requests.exceptions.ConnectTimeout(
            f'HTTPSConnectionPool: Max retries exceeded with url: {request.url}')

    original_send = requests.Session.send
    requests.Session.send = timeout
    try:
        from app.services.ip_service import get_vpn_data
        get_vpn_data('192.0.2.7')
        log = logging.getLogger('app.services.probe')
        try:
            requests.get(f'https://api.example.test/lookup?ip=1&token={VPN_KEY}&format=json')
        except requests.RequestException:
            log.exception('lookup failed')
        log.error('literal value %s in args', os.environ['SOME_OTHER_TOKEN'])
        log.error('https://x.test/?apikey=short1&key=abc')
    finally:
        requests.Session.send = original_send
        for h, s in saved:
            h.setStream(s)

    out = stream.getvalue()
    check('VPNapi.io API request failed' in out, f'the VPNapi failure was not logged: {out[:200]!r}')
    check(VPN_KEY not in out, 'the VPNapi key reached the log')
    check('tok-abcdef0123456789' not in out, 'an env token passed as a log arg reached the log')
    check('apikey=short1' not in out and 'key=abc' not in out,
          'a short credential query parameter reached the log')
    check(out.count(REDACTED) >= 4, f'expected redaction markers, got {out.count(REDACTED)}')
    check('Traceback' in out and 'format=json' in out,
          'redaction removed more than the credential from the traceback')

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print(f'PASS: {cases} cases')


if __name__ == '__main__':
    main()
