import os
import socket
import requests
import logging
import threading
import time
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import builtwith
from urllib3.util.retry import Retry
from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.exceptions import ConnectTimeoutError, NewConnectionError
from ..utils.cache import timed_lru_cache
from ..utils.rate_limiter import RateLimiter
from ..utils.constants import TIMEOUT_SHORT, TIMEOUT_MEDIUM
from ..utils.url_guard import UnsafeURLError, connect_checked, validate_target
from datetime import timedelta
import hashlib
from concurrent.futures import ThreadPoolExecutor, as_completed

logger = logging.getLogger(__name__)


# Redirects are followed by hand so every hop passes url_guard. requests (and builtwith's
# urllib) follow a 302 to anywhere, so a public page that redirects to 127.0.0.1, the
# admin container or a LAN host used to be fetched, with its headers, title and meta
# tags handed back to whoever asked.
MAX_REDIRECTS = 5
# The body is only parsed for a title, meta tags and technology fingerprints; a
# multi-gigabyte download must not be read into memory to find them.
MAX_BODY_BYTES = 5 * 1024 * 1024
# Whole-fetch ceiling, redirects included. requests' timeout applies to each socket read,
# so a server that sends one byte every few seconds held a request thread indefinitely
# (verified: still reading after 40 s at 1 byte/s, with 5 MB to go); eight of those
# occupy every gunicorn thread.
MAX_FETCH_SECONDS = 30

# Sockets opened by the safe_fetch running on this thread, so its deadline can shut
# them down. A blocked recv() is woken by shutdown(), not by close() from another thread.
_fetch_scope = threading.local()


class _RefusedConnection(NewConnectionError):
    """The host resolved to an address url_guard refuses, so nothing was dialed."""


class _CheckedConnectionMixin:
    """Dial through url_guard.connect_checked instead of resolving ``host`` again.

    validate_target() resolves the name to judge it, and urllib3 used to resolve it a
    second time to connect. A short-TTL record can answer a public address to the first
    lookup and 127.0.0.1 to the second, and the page behind it came back with its title,
    headers and meta tags (reproduced against safe_fetch). The address dialed is now the
    address that was judged. TLS still verifies against ``self.host``.
    """

    def _new_conn(self):
        timeout = self.timeout if isinstance(self.timeout, (int, float)) else socket.getdefaulttimeout()
        try:
            sock = connect_checked(self._dns_host, self.port, timeout,
                                   source_address=self.source_address)
        except UnsafeURLError as exc:
            raise _RefusedConnection(self, f'refused: {exc}') from exc
        except socket.timeout as exc:
            raise ConnectTimeoutError(
                self, f'Connection to {self.host} timed out. (connect timeout={timeout})') from exc
        except OSError as exc:
            raise NewConnectionError(self, f'Failed to establish a new connection: {exc}') from exc
        for option in self.socket_options or ():
            sock.setsockopt(*option)
        return sock

    def connect(self):
        super().connect()
        # The final socket (TLS-wrapped for https), recorded by object: http.client drops
        # the connection's own reference on a will-close response while the body is still
        # being read through it.
        sockets = getattr(_fetch_scope, 'sockets', None)
        if sockets is not None and self.sock is not None:
            sockets.append(self.sock)


class _CheckedHTTPConnection(_CheckedConnectionMixin, HTTPConnection):
    pass


class _CheckedHTTPSConnection(_CheckedConnectionMixin, HTTPSConnection):
    pass


class _CheckedHTTPPool(HTTPConnectionPool):
    ConnectionCls = _CheckedHTTPConnection


class _CheckedHTTPSPool(HTTPSConnectionPool):
    ConnectionCls = _CheckedHTTPSConnection


class CheckedAdapter(HTTPAdapter):
    """An HTTPAdapter whose every connection goes through url_guard.connect_checked."""

    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {
            'http': _CheckedHTTPPool, 'https': _CheckedHTTPSPool}

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        # Through a proxy the proxy resolves the name, so the check above means nothing.
        raise UnsafeURLError('proxied fetches are not allowed for untrusted URLs')


def checked_session(session=None):
    """``session`` (or a new one) with CheckedAdapter mounted for http and https, keeping
    any retry policy the caller configured, and with environment proxies ignored."""
    session = session if session is not None else requests.Session()
    session.trust_env = False
    adapters = getattr(session, 'adapters', None) or {}
    for prefix in ('http://', 'https://'):
        current = adapters.get(prefix)
        retries = getattr(current, 'max_retries', 0)
        session.mount(prefix, CheckedAdapter(max_retries=retries))
    return session


def _refused(exc):
    """The _RefusedConnection somewhere in a requests exception's cause chain, or None."""
    seen = set()
    stack = [exc]
    while stack:
        item = stack.pop()
        if item is None or id(item) in seen:
            continue
        seen.add(id(item))
        if isinstance(item, _RefusedConnection):
            return item
        stack.extend([getattr(item, 'reason', None), item.__cause__, item.__context__,
                      *(arg for arg in getattr(item, 'args', ()) if isinstance(arg, BaseException))])
    return None


def safe_fetch(url, *, session=None, timeout=TIMEOUT_MEDIUM, max_redirects=MAX_REDIRECTS,
               deadline=None):
    """GET `url`, validating it and every redirect target with url_guard.validate_target,
    and connecting only to the address that validation approved (see
    _CheckedConnectionMixin).

    Returns the final requests.Response, its body capped at MAX_BODY_BYTES and already
    read, with `.history` holding the earlier hops. Raises UnsafeURLError when any hop is
    not a public http(s) target, and requests' own exceptions for transport failures;
    requests.Timeout once the whole fetch passes ``deadline`` seconds (MAX_FETCH_SECONDS).
    """
    deadline = MAX_FETCH_SECONDS if deadline is None else deadline
    owned = session is None
    http = checked_session(session)
    sockets = []
    expired = threading.Event()

    def expire():
        expired.set()
        for sock in list(sockets):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    timer = threading.Timer(deadline, expire)
    timer.daemon = True
    _fetch_scope.sockets = sockets
    timer.start()
    try:
        try:
            response = _fetch_hops(http, url, timeout, max_redirects)
        except Exception as exc:
            if expired.is_set() and not isinstance(exc, UnsafeURLError):
                raise requests.Timeout(f'fetch took longer than {deadline}s') from exc
            raise
        if expired.is_set():
            # Shut down mid-body: what was read is a truncated page, not the page.
            raise requests.Timeout(f'fetch took longer than {deadline}s')
        return response
    finally:
        timer.cancel()
        _fetch_scope.sockets = None
        if owned:
            http.close()


def _fetch_hops(http, url, timeout, max_redirects):
    history = []
    current = url
    for _ in range(max_redirects + 1):
        target = validate_target(current)
        try:
            response = http.get(target.url, timeout=timeout, allow_redirects=False, stream=True)
        except requests.ConnectionError as exc:
            refused = _refused(exc)
            if refused is not None:
                raise UnsafeURLError(str(refused.__cause__ or refused)) from exc
            raise
        try:
            body = bytearray()
            for chunk in response.iter_content(65536):
                body.extend(chunk)
                if len(body) >= MAX_BODY_BYTES:
                    del body[MAX_BODY_BYTES:]
                    break
        finally:
            response.close()
        response._content = bytes(body)
        location = response.headers.get('Location')
        if response.is_redirect and location:
            history.append(response)
            current = urljoin(target.url, location)
            continue
        response.history = history
        return response
    raise UnsafeURLError(f'more than {max_redirects} redirects')


urlscan_limiter = RateLimiter(max_requests=2, time_window=timedelta(seconds=1))
builtwith_limiter = RateLimiter(max_requests=2, time_window=timedelta(seconds=1))


def setup_url_services(app):
    pass


def submit_to_urlscan(url, wait_for_result=False, max_polls=3):
    """Without `wait_for_result` this returns the scan link immediately; with it, polls
    up to `max_polls` times, waiting 5 seconds between attempts.
    """
    api_key = os.getenv('URLSCAN_API_KEY')
    if not api_key:
        logger.debug("URLSCAN_API_KEY not configured")
        return None

    headers = {
        'API-Key': api_key,
        'Content-Type': 'application/json'
    }

    data = {
        'url': url,
        'visibility': 'unlisted'
    }

    try:
        urlscan_limiter.acquire()

        response = requests.post(
            'https://urlscan.io/api/v1/scan/',
            headers=headers,
            json=data,
            timeout=TIMEOUT_MEDIUM
        )

        if response.status_code == 429:
            logger.warning("URLscan rate limit exceeded")
            return {'status': 'rate_limited', 'message': 'Rate limit exceeded'}

        response.raise_for_status()
        result = response.json()

        scan_id = result.get('uuid')
        scan_url = result.get('result')

        if not scan_id:
            return None

        if not wait_for_result:
            return {
                'status': 'submitted',
                'scan_id': scan_id,
                'result_url': scan_url or f'https://urlscan.io/result/{scan_id}/',
                'api_url': f'https://urlscan.io/api/v1/result/{scan_id}/',
                'message': 'Scan submitted. Results will be available shortly.'
            }

        for i in range(max_polls):
            time.sleep(5)
            try:
                result_response = requests.get(
                    f'https://urlscan.io/api/v1/result/{scan_id}/',
                    headers=headers,
                    timeout=TIMEOUT_MEDIUM
                )
                if result_response.status_code == 200:
                    data = result_response.json()
                    data['status'] = 'completed'
                    return data
            except Exception as e:
                logger.debug(f"URLscan result polling attempt failed: {e}")

        return {
            'status': 'pending',
            'scan_id': scan_id,
            'result_url': scan_url or f'https://urlscan.io/result/{scan_id}/',
            'message': f'Scan still processing after {max_polls * 5}s. Check the link for results.'
        }

    except requests.Timeout:
        logger.warning(f"URLscan submission timed out for {url}")
        return {'status': 'timeout', 'message': 'Request timed out'}
    except Exception as e:
        logger.error(f"Error submitting to urlscan.io: {str(e)}")
        return None


@timed_lru_cache(seconds=1800, maxsize=500)
def get_favicon_hash(url):
    try:
        parsed = urlparse(url)
        favicon_url = f"{parsed.scheme}://{parsed.netloc}/favicon.ico"
        resp = safe_fetch(favicon_url, timeout=TIMEOUT_SHORT)
        if resp.status_code == 200 and len(resp.content) > 0:
            h = hashlib.md5(resp.content).hexdigest()
            return {'url': favicon_url, 'md5': h, 'size': len(resp.content)}
    except Exception as e:
        logger.debug(f"Error fetching favicon: {str(e)}")
    return None


def parse_opengraph_twitter(soup):
    og = {}
    twitter = {}
    for tag in soup.find_all('meta'):
        prop = tag.get('property', '')
        name = tag.get('name', '')
        content = tag.get('content', '')
        if prop.startswith('og:'):
            og[prop] = content
        if name.startswith('twitter:'):
            twitter[name] = content
    return {'opengraph': og, 'twitter': twitter}


def check_phishtank_url(url):
    return f'https://phishtank.org/search.php?valid=y&active=y&Search={url}'


def get_google_safebrowsing_link(url):
    encoded_url = requests.utils.quote(url, safe='')
    return f'https://transparencyreport.google.com/safe-browsing/search?url={encoded_url}'


@timed_lru_cache(seconds=1800, maxsize=500)
def get_tech_stack(url):
    try:
        # builtwith fetches with urllib when it is not handed the page, following any
        # redirect; give it the guarded response so it never fetches on its own.
        response = safe_fetch(url)
        builtwith_limiter.acquire()
        return builtwith.builtwith(url, headers=response.headers, html=response.text)
    except Exception as e:
        logger.debug(f"Could not detect technologies: {e}")
        return {}


def analyze_url(url, deep_scan=False):
    """`deep_scan` waits for URLscan results (favicon, tech, screenshot) instead of
    returning early."""
    try:
        session = requests.Session()
        retry_strategy = Retry(
            total=2,
            backoff_factor=0.5,
            status_forcelist=[429, 500, 502, 503, 504]
        )
        adapter = HTTPAdapter(max_retries=retry_strategy)
        session.mount("http://", adapter)
        session.mount("https://", adapter)

        parsed_url = urlparse(url)

        # SSRF guard: the URL and every redirect it leads to must be a public target.
        try:
            response = safe_fetch(url, session=session, timeout=TIMEOUT_MEDIUM)
        except UnsafeURLError as exc:
            logger.warning('Blocked URL fetch of %s: %s', url, exc)
            return {'error': 'URL host resolves to a private or reserved address', 'url': url}

        redirect_chain = []
        if response.history:
            for resp in response.history:
                redirect_chain.append({
                    'url': resp.url,
                    'status_code': resp.status_code,
                    'headers': dict(resp.headers)
                })

        final_response = {
            'url': response.url,
            'status_code': response.status_code,
            'content_type': response.headers.get('content-type', ''),
            'headers': dict(response.headers),
            'redirect_chain': redirect_chain
        }

        security_headers = {
            'Strict-Transport-Security': response.headers.get('Strict-Transport-Security', 'Not Set'),
            'X-Frame-Options': response.headers.get('X-Frame-Options', 'Not Set'),
            'X-Content-Type-Options': response.headers.get('X-Content-Type-Options', 'Not Set'),
            'Content-Security-Policy': response.headers.get('Content-Security-Policy', 'Not Set'),
            'X-XSS-Protection': response.headers.get('X-XSS-Protection', 'Not Set'),
            'Referrer-Policy': response.headers.get('Referrer-Policy', 'Not Set'),
            'Permissions-Policy': response.headers.get('Permissions-Policy', 'Not Set'),
        }

        meta_tags = []
        title = ''
        og_twitter = {'opengraph': {}, 'twitter': {}}
        if 'text/html' in response.headers.get('content-type', '').lower():
            soup = BeautifulSoup(response.text, 'html.parser')
            meta_tags = [{'name': tag.get('name', ''), 'content': tag.get('content', '')}
                         for tag in soup.find_all('meta') if tag.get('name') or tag.get('content')]
            title = soup.title.string if soup.title else ''
            og_twitter = parse_opengraph_twitter(soup)

        result = {
            'url_analysis': {
                'parsed_url': {
                    'scheme': parsed_url.scheme,
                    'netloc': parsed_url.netloc,
                    'path': parsed_url.path,
                    'params': parsed_url.params,
                    'query': parsed_url.query,
                    'fragment': parsed_url.fragment
                },
                'response': final_response,
                'security_headers': security_headers,
                'technologies': {},
                'meta_tags': meta_tags[:20],
                'title': title,
                'urlscan_analysis': None,
                'screenshot_url': None,
                'favicon': None,
                'opengraph': og_twitter['opengraph'],
                'twitter': og_twitter['twitter'],
                'phishtank_url': check_phishtank_url(url),
                'safebrowsing_url': get_google_safebrowsing_link(url),
                'scan_mode': 'deep' if deep_scan else 'quick'
            }
        }

        if not deep_scan:
            with ThreadPoolExecutor(max_workers=3) as executor:
                futures = {
                    executor.submit(get_favicon_hash, url): 'favicon',
                    executor.submit(get_tech_stack, url): 'tech',
                    executor.submit(submit_to_urlscan, url, False): 'urlscan',
                }
                for future in as_completed(futures, timeout=TIMEOUT_MEDIUM):
                    key = futures[future]
                    try:
                        data = future.result(timeout=TIMEOUT_SHORT)
                        if key == 'favicon':
                            result['url_analysis']['favicon'] = data
                        elif key == 'tech':
                            result['url_analysis']['technologies'] = data or {}
                        elif key == 'urlscan':
                            result['url_analysis']['urlscan_analysis'] = data
                    except Exception as e:
                        logger.debug(f"URL sub-analysis task failed: {e}")

            return result

        with ThreadPoolExecutor(max_workers=4) as executor:
            futures = {
                executor.submit(get_favicon_hash, url): 'favicon',
                executor.submit(get_tech_stack, url): 'tech',
                executor.submit(submit_to_urlscan, url, True, 6): 'urlscan',  # Wait up to 30s
            }

            for future in as_completed(futures, timeout=45):
                key = futures[future]
                try:
                    data = future.result(timeout=TIMEOUT_MEDIUM)
                    if key == 'favicon':
                        result['url_analysis']['favicon'] = data
                    elif key == 'tech':
                        result['url_analysis']['technologies'] = data or {}
                    elif key == 'urlscan':
                        result['url_analysis']['urlscan_analysis'] = data
                        if data and data.get('status') == 'completed':
                            result['url_analysis']['screenshot_url'] = data.get('task', {}).get('screenshotURL')
                except Exception as e:
                    logger.debug(f"URL analysis {key} failed: {e}")

        return result

    except requests.Timeout:
        logger.warning(f"URL analysis timed out for {url}")
        return {'error': 'Request timed out', 'url': url}
    except requests.RequestException as e:
        logger.error(f"Error analyzing URL: {str(e)}")
        return {'error': str(e), 'url': url}
    except Exception as e:
        logger.error(f"Unexpected error analyzing URL: {str(e)}")
        return {'error': str(e), 'url': url}


def analyze_url_quick(url):
    return analyze_url(url, deep_scan=False)


def analyze_url_deep(url):
    return analyze_url(url, deep_scan=True)
