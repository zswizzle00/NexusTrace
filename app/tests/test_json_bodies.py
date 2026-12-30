"""JSON routes must answer a body of the wrong shape with a 400, never a 500.

Found by a hostile-input sweep: a body that parsed to a list, a string, a number or
null, or an object whose field was not a string, raised AttributeError in the view.
/api/ip/check_ip and the enrichment API returned a bare 500; /api/domain/check_domain
and /api/domain/analyze_url also echoed the exception text ("'list' object has no
attribute 'get'") back to the client. Every case here is rejected before any upstream
source is called, so nothing touches the network.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from app import create_app
from app.utils import api_auth

failures = []
cases = 0


def check(condition, message):
    global cases
    cases += 1
    if not condition:
        failures.append(message)


API = {'X-API-Key': 'test-key'}

# (path, field, extra headers)
ROUTES = [
    ('/api/ip/check_ip', 'ip', {}),
    ('/api/domain/check_domain', 'domain', {}),
    ('/api/domain/analyze_url', 'url', {}),
    ('/api/enrich/ip', 'ip', API),
    ('/api/enrich/domain', 'indicator', API),
    ('/api/enrich/batch', 'indicators', API),
    ('/api/cyberchef/recipes', 'name', {}),
]

SHAPES = [('a list', [1]), ('a string', 'x'), ('a number', 5), ('null', None)]
FIELDS = [('a number', 5), ('a list', []), ('an object', {}), ('null', None)]
LEAKS = ('object has no attribute', 'Traceback', 'NoneType')


def main():
    saved = api_auth.load_api_keys
    api_auth.load_api_keys = lambda: {'test-key': {'active': True}}
    try:
        app = create_app()
        app.config['WTF_CSRF_ENABLED'] = False
        client = app.test_client()

        def post(path, body, headers, raw=False):
            if raw:
                return client.post(path, data=body, content_type='text/plain', headers=headers)
            return client.post(path, data=json.dumps(body), content_type='application/json',
                               headers=headers)

        for path, field, headers in ROUTES:
            attempts = [(f'a body that is {label}', body, False) for label, body in SHAPES]
            if field != 'indicators':
                # The batch route already rejected a non-list field with a 400.
                attempts += [(f'{field} as {label}', {field: value}, False)
                             for label, value in FIELDS]
            attempts.append(('a text/plain body', 'not json', True))
            for label, body, raw in attempts:
                r = post(path, body, headers, raw)
                text = r.get_data(as_text=True)
                check(r.status_code == 400, f'{path} with {label}: {r.status_code} {text[:80]!r}')
                check(not any(leak in text for leak in LEAKS), f'{path} with {label} leaks {text[:80]!r}')
                check(r.is_json, f'{path} with {label} did not answer in JSON')

        # Well-formed bodies still reach the route's own validation.
        r = post('/api/domain/check_domain', {'domain': 'not a domain'}, {})
        check(r.status_code == 400 and 'Invalid domain format' in r.get_data(as_text=True),
              f'a well-formed check_domain body no longer reaches validation: {r.status_code}')
        r = post('/api/ip/check_ip', {'ip': 'not-an-ip'}, {})
        check(r.status_code == 400 and 'Invalid IP' in r.get_data(as_text=True),
              f'a well-formed check_ip body no longer reaches validation: {r.status_code}')

        # An upstream failure is a 502 with a generic message, not a 500 that forwards
        # the provider's own error text.
        from app.routes import ip_routes
        saved_vpn = ip_routes.get_vpn_data
        for upstream in (None, {'error': 'upstream-internal-detail'}):
            ip_routes.get_vpn_data = lambda ip, value=upstream: value
            try:
                r = post('/api/ip/check_ip', {'ip': '8.8.8.8'}, {})
            finally:
                ip_routes.get_vpn_data = saved_vpn
            text = r.get_data(as_text=True)
            check(r.status_code == 502 and 'upstream-internal-detail' not in text,
                  f'check_ip with VPNapi returning {upstream!r}: {r.status_code} {text[:80]!r}')
    finally:
        api_auth.load_api_keys = saved

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print(f'PASS: {cases} cases')


if __name__ == '__main__':
    main()
