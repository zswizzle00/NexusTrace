"""ProxyFix trusts only the forwarded headers nginx.conf sets (X-Forwarded-For and
X-Forwarded-Proto). nginx passes a client's X-Forwarded-Host and X-Forwarded-Prefix
through unchanged, so believing them let any visitor pick the host and prefix of a
generated URL - an open redirect via `X-Forwarded-Prefix: //evil.example`."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

failures = []
cases = 0


def case(condition, message):
    global cases
    cases += 1
    if not condition:
        failures.append(message)


def main():
    os.environ.setdefault('SECRET_KEY', 'test-only')
    os.environ['ABUSE_GUARD'] = 'off'
    from flask import url_for
    from app import create_app
    app = create_app()
    client = app.test_client()

    # Registered before the first request; reads what the WSGI middleware produced.
    probe = {}

    @app.route('/__proxy_probe')
    def proxy_probe():
        from flask import request
        probe.update(host=request.host, script_root=request.script_root,
                     remote_addr=request.remote_addr, scheme=request.scheme,
                     external=url_for('home.home', _external=True))
        return ''

    # A tokenless POST fails CSRF, and the handler redirects to url_for('home.home').
    response = client.post('/submit/queue', headers={
        'X-Forwarded-Prefix': '//evil.example',
        'X-Forwarded-Host': 'evil.example',
    })
    location = response.headers.get('Location', '')
    case(response.status_code == 303, f'CSRF failure status is {response.status_code}')
    case('evil.example' not in location, f'redirect followed a forwarded header: {location}')
    case(location in ('/', 'http://localhost/'), f'redirect went to {location}')

    client.get('/__proxy_probe', headers={
        'Host': 'nexustrace.test',
        'X-Forwarded-Host': 'evil.example',
        'X-Forwarded-Prefix': '/evil',
        'X-Forwarded-For': '203.0.113.7',
        'X-Forwarded-Proto': 'https',
    })
    case(probe.get('host') == 'nexustrace.test', f'host taken from a forwarded header: {probe}')
    case(probe.get('script_root') == '', f'prefix taken from a forwarded header: {probe}')
    case(probe.get('external') == 'https://nexustrace.test/', f'external URL is {probe}')
    # The two headers nginx does set are still honoured.
    case(probe.get('remote_addr') == '203.0.113.7', f'X-Forwarded-For ignored: {probe}')
    case(probe.get('scheme') == 'https', f'X-Forwarded-Proto ignored: {probe}')

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print(f'PASS: {cases} proxy header cases')


if __name__ == '__main__':
    main()
