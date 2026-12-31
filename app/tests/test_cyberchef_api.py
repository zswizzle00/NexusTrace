"""/api/cyberchef/run must answer a malformed body with a JSON 400, never a 500.

A JSON body that was not an object (a list, a string, null) raised AttributeError on
`data.get` and returned a 500 with a traceback in the log; a non-JSON body got
Flask's HTML 415 or 400 from an endpoint that otherwise speaks JSON.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from app import create_app

failures = []
cases = 0


def check(condition, message):
    global cases
    cases += 1
    if not condition:
        failures.append(message)


def main():
    app = create_app()
    app.config['WTF_CSRF_ENABLED'] = False
    client = app.test_client()

    bad = [
        ('plain text', dict(data='x', content_type='text/plain')),
        ('malformed JSON', dict(data='{"input":', content_type='application/json')),
        ('a list', dict(json=[1, 2])),
        ('a string', dict(json='s')),
        ('null', dict(data='null', content_type='application/json')),
        ('no body', dict()),
    ]
    for label, kwargs in bad:
        r = client.post('/api/cyberchef/run', **kwargs)
        body = r.get_json(silent=True) or {}
        check(r.status_code == 400 and 'error' in body,
              f'{label}: status {r.status_code}, body {r.get_data(as_text=True)[:80]!r}')
        check('Traceback' not in r.get_data(as_text=True), f'{label}: response leaks a traceback')

    r = client.post('/api/cyberchef/run', json={'input': 'aGk=', 'recipe': 'From_Base64'})
    check(r.status_code == 200 and r.get_json() == {'input': 'aGk=', 'recipe': 'From_Base64'},
          f'a valid body no longer echoes: {r.status_code} {r.get_data(as_text=True)[:80]!r}')

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print(f'PASS: {cases} cases')


if __name__ == '__main__':
    main()
