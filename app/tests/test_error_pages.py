"""404, 405 and 500 render inside the site layout for pages, and stay plain for /api/."""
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
    from app import create_app
    app = create_app()

    @app.route('/__test_boom')
    def boom():
        raise RuntimeError('secret detail that must not reach the page')

    client = app.test_client()

    for path, status, title in (('/no/such/page', 404, 'Page not found'),
                                ('/url_scan/not-a-scan', 404, 'Page not found'),
                                ('/__test_boom', 500, 'Something went wrong')):
        response = client.get(path)
        body = response.get_data(as_text=True)
        case(response.status_code == status, f'{path}: status {response.status_code}, expected {status}')
        case(title in body, f'{path}: page does not say {title!r}')
        case('nt-header' in body and 'nt-footer' in body, f'{path}: rendered without the site layout')
        case('Traceback' not in body and 'secret detail' not in body, f'{path}: leaks the exception')

    response = client.get('/api/hash/check_hash')
    case(response.status_code == 405, f'GET check_hash: status {response.status_code}')
    case('nt-header' not in response.get_data(as_text=True), '/api/ errors gained the HTML layout')

    # Malformed bodies are a 400 with a fixed message, not a 500 echoing the exception.
    app.config['WTF_CSRF_ENABLED'] = False
    for body in ('', 'null', '[1]', '{"hash": 5}', 'not json'):
        response = client.post('/api/hash/check_hash', data=body, content_type='application/json')
        payload = response.get_json(silent=True) or {}
        case(response.status_code == 400, f'check_hash {body!r}: status {response.status_code}')
        case(payload.get('error') == 'Hash is required', f'check_hash {body!r}: error {payload.get("error")!r}')

    response = client.post('/privacy')
    case(response.status_code == 405, f'POST /privacy: status {response.status_code}')
    case('Method not allowed' in response.get_data(as_text=True), 'POST /privacy: no 405 page')
    case('GET' in response.headers.get('Allow', ''), f'405 lost its Allow header: {response.headers.get("Allow")!r}')

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print(f'PASS: {cases} error page cases')


if __name__ == '__main__':
    main()
