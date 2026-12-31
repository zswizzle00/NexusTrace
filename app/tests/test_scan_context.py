"""The scanner's browser context options that are SSRF controls, not preferences.

* ``service_workers='block'``: a scanned page's service worker fetches outside the page,
  and Chromium follows a redirect from it without the fetch guard seeing the second hop.
  Reproduced against a real Chromium: a worker's ``fetch('/r')`` answered with a 302 to a
  private address reached a listener there. With workers blocked it did not.
* ``proxy`` plus ``--proxy-bypass-list=<-loopback>``: every connection goes through the
  scan's egress proxy (scan_egress), which dials only addresses url_guard approved at
  connect time. Without the bypass flag Chromium sends loopback hosts around the proxy.

No Chromium here: sync_playwright is replaced by fakes that record what run_scan asks for.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import logging

logging.disable(logging.CRITICAL)

import playwright.sync_api as sync_api  # noqa: E402

from app.services.scan_service import run_scan  # noqa: E402


class Stop(Exception):
    """Raised by the fake page to end the scan once the context exists."""


class FakePage:
    def evaluate(self, *args, **kwargs):
        raise Stop('enough')


class Response:
    status = 200
    status_text = 'OK'
    headers = {'content-type': 'text/html'}


class FakeRequestAPI:
    def fetch(self, *args, **kwargs):
        return Response()


class FakeContext:
    request = FakeRequestAPI()

    def route(self, *args):
        pass

    def route_web_socket(self, *args):
        pass

    def new_page(self):
        return FakePage()


class FakeBrowser:
    def __init__(self):
        self.context_kwargs = None

    def new_context(self, **kwargs):
        self.context_kwargs = kwargs
        return FakeContext()

    def close(self):
        pass


class FakePlaywright:
    def __init__(self):
        self.browser = FakeBrowser()
        self.chromium = self
        self.launch_kwargs = None

    def launch(self, **kwargs):
        self.launch_kwargs = kwargs
        return self.browser

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def main():
    failures = []
    fake = FakePlaywright()
    original = sync_api.sync_playwright
    sync_api.sync_playwright = lambda: fake
    try:
        run_scan('http://93.184.216.34/')
    finally:
        sync_api.sync_playwright = original

    kwargs = fake.browser.context_kwargs
    if kwargs is None:
        failures.append('run_scan never created a browser context')
    elif kwargs.get('service_workers') != 'block':
        failures.append(f"new_context(service_workers={kwargs.get('service_workers')!r}), "
                        "expected 'block'")

    launch = fake.launch_kwargs or {}
    server = (launch.get('proxy') or {}).get('server') or ''
    if not server.startswith('http://127.0.0.1:'):
        failures.append(f'Chromium launched without the egress proxy: proxy={launch.get("proxy")!r}')
    if '--proxy-bypass-list=<-loopback>' not in (launch.get('args') or []):
        failures.append(f'loopback would bypass the egress proxy: args={launch.get("args")!r}')

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print('PASS: 3 cases')


if __name__ == '__main__':
    main()
