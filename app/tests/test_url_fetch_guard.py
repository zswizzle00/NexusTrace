"""URL analysis fetches (analyze_url, the favicon hash, builtwith) must not follow a
redirect into a private address. requests and urllib follow a 302 anywhere, so a public
page redirecting to 127.0.0.1, the admin container or a LAN host used to be fetched and
its headers, title and meta tags returned to the caller.

No network: every fetch goes to a fake session, targets are IP literals (no DNS), and
urllib.request.urlopen is replaced so a fetch builtwith makes on its own is caught."""
import os
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import logging

logging.disable(logging.CRITICAL)

from app.services import url_service            # noqa: E402
from app.utils.url_guard import UnsafeURLError  # noqa: E402

failures = []
cases = 0

PUBLIC = 'http://93.184.216.34'   # an IP literal, so url_guard needs no DNS


def case(condition, message):
    global cases
    cases += 1
    if not condition:
        failures.append(message)


class FakeResponse:
    def __init__(self, url, status=200, headers=None, body=b''):
        self.url = url
        self.status_code = status
        self.headers = dict(headers or {})
        self._body = body
        self.history = []
        self._content = None

    @property
    def is_redirect(self):
        return 'Location' in self.headers and self.status_code in (301, 302, 303, 307, 308)

    def iter_content(self, size):
        for i in range(0, len(self._body), size):
            yield self._body[i:i + size]

    def close(self):
        pass

    @property
    def content(self):
        return self._content

    @property
    def text(self):
        return (self._content or b'').decode('utf-8', 'replace')


class FakeSession:
    """Serves a fixed route table and records every URL requested."""

    def __init__(self, routes):
        self.routes = routes
        self.requested = []

    def get(self, url, **kwargs):
        self.requested.append(url)
        if kwargs.get('allow_redirects', True):
            failures.append(f'{url} fetched with allow_redirects on')
        status, headers, body = self.routes.get(url, (404, {}, b''))
        return FakeResponse(url, status, headers, body)

    def mount(self, *args):
        pass

    def close(self):
        pass


def to_internal():
    return FakeSession({
        f'{PUBLIC}/': (302, {'Location': 'http://127.0.0.1:5051/admin'}, b''),
        f'{PUBLIC}/favicon.ico': (302, {'Location': 'http://10.0.0.1/favicon.ico'}, b''),
        'http://127.0.0.1:5051/admin': (200, {'Content-Type': 'text/html'},
                                        b'<title>internal secret</title>'),
        'http://10.0.0.1/favicon.ico': (200, {}, b'internal-icon'),
    })


def refuse_urlopen(escaped):
    """A stand-in for urlopen or socket.create_connection: records, never connects."""
    def urlopen(*args, **kwargs):
        escaped.append(args)
        raise OSError('no network in this test')
    return urlopen


def main():
    # A public URL that redirects to loopback is refused before the second hop.
    session = to_internal()
    try:
        url_service.safe_fetch(f'{PUBLIC}/', session=session)
        case(False, 'a redirect to loopback was followed')
    except UnsafeURLError:
        pass
    case(session.requested == [f'{PUBLIC}/'], f'requested {session.requested}')

    # A direct private target is refused without any request.
    session = to_internal()
    for bad in ('http://127.0.0.1/', 'http://169.254.169.254/latest/meta-data/',
                'file:///etc/passwd', 'http://[::1]/'):
        try:
            url_service.safe_fetch(bad, session=session)
            case(False, f'{bad} was fetched')
        except UnsafeURLError:
            pass
    case(session.requested == [], f'private targets reached the network: {session.requested}')

    # A public-to-public redirect is still followed, and the body is capped.
    saved_cap = url_service.MAX_BODY_BYTES
    url_service.MAX_BODY_BYTES = 10
    try:
        session = FakeSession({
            f'{PUBLIC}/': (301, {'Location': '/home'}, b''),
            f'{PUBLIC}/home': (200, {'Content-Type': 'text/html'}, b'x' * 100),
        })
        response = url_service.safe_fetch(f'{PUBLIC}/', session=session)
        case(response.status_code == 200 and response.url == f'{PUBLIC}/home',
             f'public redirect not followed: {response.url}')
        case(len(response.history) == 1, 'the redirect hop is kept in history')
        case(len(response.content) == 10, f'body not capped: {len(response.content)} bytes')
    finally:
        url_service.MAX_BODY_BYTES = saved_cap

    # A redirect loop stops.
    session = FakeSession({f'{PUBLIC}/': (302, {'Location': f'{PUBLIC}/'}, b'')})
    try:
        url_service.safe_fetch(f'{PUBLIC}/', session=session)
        case(False, 'a redirect loop did not stop')
    except UnsafeURLError:
        pass
    case(len(session.requested) == url_service.MAX_REDIRECTS + 1,
         f'loop made {len(session.requested)} requests')

    # The three callers. requests.get/Session and urlopen are swapped for fakes, so
    # anything that bypasses safe_fetch shows up as a request to an internal address or
    # in `escaped`.
    escaped = []
    saved = (url_service.requests.get, url_service.requests.Session, urllib.request.urlopen)
    fake = to_internal()
    url_service.requests.get = fake.get
    url_service.requests.Session = lambda: fake
    urllib.request.urlopen = refuse_urlopen(escaped)
    try:
        result = url_service.analyze_url(f'{PUBLIC}/')
        case(isinstance(result, dict) and 'error' in result,
             f'analyze_url followed the redirect: {str(result)[:200]}')
        case('internal secret' not in str(result), 'internal page content was returned')

        favicon = url_service.get_favicon_hash(f'{PUBLIC}/')
        case(favicon is None, f'favicon followed the redirect: {favicon}')

        tech = url_service.get_tech_stack(f'{PUBLIC}/')
        case(tech == {}, f'builtwith analysed an internal page: {tech}')
        case(escaped == [], f'builtwith fetched on its own: {escaped}')
        case('http://127.0.0.1:5051/admin' not in fake.requested
             and 'http://10.0.0.1/favicon.ico' not in fake.requested,
             f'an internal address was requested: {fake.requested}')
    finally:
        (url_service.requests.get, url_service.requests.Session,
         urllib.request.urlopen) = saved

    # get_ssl_info opens a raw TLS connection; a name resolving inside the network must
    # not get one. IP literals keep this offline: url_guard refuses them before DNS.
    from app.services import domain_service
    connects = []
    saved_connect = domain_service.socket.create_connection
    domain_service.socket.create_connection = refuse_urlopen(connects)
    try:
        for internal in ('127.0.0.1', '10.0.0.5', '169.254.169.254', 'localhost'):
            case(domain_service.get_ssl_info(internal) is None, f'{internal} returned SSL info')
        case(connects == [], f'get_ssl_info connected to an internal host: {connects}')
    finally:
        domain_service.socket.create_connection = saved_connect

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print(f'PASS: {cases} URL fetch guard cases')


if __name__ == '__main__':
    main()
