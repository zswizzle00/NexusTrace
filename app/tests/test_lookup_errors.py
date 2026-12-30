"""The event and AADSTS lookups must not hand upstream exception text to the client.

/api/event/search and /api/azure_error/search return the service's dict as JSON, and
on a failed upstream call that dict carried str(e): "HTTPSConnectionPool(host=...):
Max retries exceeded with url: ...". Found by a hostile-input sweep with upstream
timeouts mocked. The transport is replaced, so nothing touches the network.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import requests

from app import create_app
from app.services.azure_error_service import get_azure_error_info
from app.services.event_service import get_event_info

failures = []
cases = 0
LEAKS = ('HTTPSConnectionPool', 'Max retries', 'internal-marker', 'login.microsoftonline',
         'ultimatewindowssecurity')


def check(condition, message):
    global cases
    cases += 1
    if not condition:
        failures.append(message)


def main():
    app = create_app()
    app.config['WTF_CSRF_ENABLED'] = False
    client = app.test_client()

    def timeout(self, request, **kwargs):
        raise requests.exceptions.ConnectTimeout(
            f'HTTPSConnectionPool(host=internal-marker): Max retries exceeded with url: {request.url}')

    original = requests.Session.send
    requests.Session.send = timeout
    try:
        for clear in (get_event_info, get_azure_error_info):
            getattr(clear, 'cache_clear', lambda: None)()
        r = client.post('/api/event/search', data={'event_id': '4625'})
        body = r.get_data(as_text=True)
        check(not any(leak in body for leak in LEAKS), f'/api/event/search leaks: {body[:160]!r}')
        check('Error fetching event information:' in body,
              'the event failure no longer carries the prefix /analyze matches on')

        r = client.post('/api/azure_error/search', data={'error_code': 'AADSTS50058'})
        body = r.get_data(as_text=True)
        check(not any(leak in body for leak in LEAKS), f'/api/azure_error/search leaks: {body[:160]!r}')
        check('Unable to fetch error information:' in body,
              'the AADSTS failure no longer carries the prefix /analyze matches on')

        r = client.post('/analyze', data={'indicator': '4625'})
        check(r.status_code == 200 and 'No results' in r.get_data(as_text=True),
              f'/analyze no longer treats a failed event lookup as no results: {r.status_code}')
    finally:
        requests.Session.send = original

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print(f'PASS: {cases} cases')


if __name__ == '__main__':
    main()
