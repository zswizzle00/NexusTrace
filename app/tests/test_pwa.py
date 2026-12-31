"""Installed-app metadata: the web manifest agrees with the pages that link it."""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

failures = []
cases = 0


def case(condition, message):
    global cases
    cases += 1
    if not condition:
        failures.append(message)


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def main():
    os.environ.setdefault('SECRET_KEY', 'test-only')
    from app import create_app
    client = create_app().test_client()
    html = client.get('/').get_data(as_text=True)

    # Static files are cached for a year, so every ?v= asset must move asset_v when it
    # changes, or an edit to it never reaches a returning browser.
    versioned = re.findall(r'"/static/([^"?]+)\?v=([^"]+)"', html)
    case(len(versioned) >= 7, f'expected the versioned CSS and JS, found {versioned}')
    for path, version in versioned:
        full = os.path.join(ROOT, 'static', path)
        before = os.stat(full)
        try:
            os.utime(full, (before.st_atime, before.st_mtime + 10_000))
            bumped = re.search(r'/static/' + re.escape(path) + r'\?v=([^"]+)"',
                               client.get('/').get_data(as_text=True)).group(1)
        finally:
            os.utime(full, (before.st_atime, before.st_mtime))
        case(bumped != version, f'editing static/{path} does not change asset_v')

    sw = read('static', 'sw.js')
    precache = re.search(r'PRECACHE_URLS = \[(.*?)\];', sw, re.S)
    case(precache is not None, 'sw.js has no PRECACHE_URLS list')
    listed = set(re.findall(r"'([^']+)'", precache.group(1))) if precache else set()
    for path, _ in versioned:
        case(f'/static/{path}' in listed, f'sw.js does not precache /static/{path}')

    # Account and result pages are sent no-store; the Cache API would keep them anyway
    # unless the worker checks. Static, but it pins the guard in place.
    navigate = sw.split("request.mode === 'navigate'", 1)[-1].split('return;', 1)[0]
    case('isStorable(response)' in navigate, 'navigations are cached without isStorable()')
    case(re.search(r'function isStorable\(response\).*no-store\|private', sw, re.S) is not None,
         'isStorable() does not refuse no-store and private responses')
    # A clone taken inside caches.open().then() runs after the page consumed the body
    # and throws, so nothing was ever cached.
    case('cache.put(request, response.clone())' not in sw,
         'sw.js clones a response after an await; clone before caches.open()')
    account = client.get('/account')
    case('no-store' in account.headers.get('Cache-Control', ''),
         f'/account is not sent no-store: {account.headers.get("Cache-Control")!r}')

    manifest = json.loads(read('static', 'favicon_io', 'site.webmanifest'))
    meta = re.search(r'<meta name="theme-color" content="([^"]+)"', html)
    case(meta is not None, 'the page has no theme-color meta')
    if meta:
        # Chrome takes the meta while a page is open and the manifest for the splash
        # screen and task switcher, so a mismatch flashes a second colour.
        case(manifest.get('theme_color', '').lower() == meta.group(1).lower(),
             f'manifest theme_color {manifest.get("theme_color")} != meta {meta.group(1)}')

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print(f'PASS: {cases} PWA cases')


if __name__ == '__main__':
    main()
