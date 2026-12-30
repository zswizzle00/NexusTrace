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
    html = create_app().test_client().get('/').get_data(as_text=True)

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
