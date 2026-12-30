"""Regression tests for the URL scanner's browser teardown (scan_service.run_scan).

Two production faults, both reproduced against real Chromium before the fix:

* A page that spins its main thread after load (`setTimeout(() => { while (1) {} })`)
  hung run_scan forever: page.evaluate() takes no timeout, so the request thread and the
  browser were never released. SCAN_DEADLINE_SECONDS now kills this scan's browser.
* When the browser went away mid-scan (renderer crash, OOM kill, or now the deadline),
  the next sync call raised TargetClosedError, which run_scan logged with
  logger.exception - an ERROR plus a traceback through playwright/_impl/_sync_base.py
  that the Splunk "app errors" alert had to be told to ignore - and browser.close() in
  the finally block could raise out of run_scan altogether.

No Chromium here: sync_playwright is replaced by fakes, and the deadline is exercised
against a real `sh` + `sleep` process tree standing in for the driver and its browser.
"""
import logging
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import playwright.sync_api as sync_api

from app.services import scan_service
from app.services.scan_service import (
    _is_browser_gone,
    _process_descendants,
    _start_scan_deadline,
    run_scan,
)


class TargetClosedError(Exception):
    """Same name as Playwright's private class, which is how run_scan recognises it."""


class Response:
    status = 200
    status_text = 'OK'
    headers = {'content-type': 'text/html'}


class FakeRequestAPI:
    def fetch(self, *args, **kwargs):
        return Response()


class FakePage:
    def __init__(self, exc):
        self.exc = exc

    def evaluate(self, *args, **kwargs):
        raise self.exc


class FakeContext:
    def __init__(self, exc):
        self.exc = exc
        self.request = FakeRequestAPI()

    def route(self, *args):
        pass

    def route_web_socket(self, *args):
        pass

    def new_page(self):
        return FakePage(self.exc)


class FakeBrowser:
    def __init__(self, exc):
        self.exc = exc
        self.close_calls = 0

    def new_context(self, **kwargs):
        return FakeContext(self.exc)

    def close(self):
        # A crashed browser cannot be closed again; this must not escape run_scan.
        self.close_calls += 1
        raise TargetClosedError('Browser.close: Target page, context or browser has been closed')


class FakePlaywright:
    def __init__(self, exc):
        self.browser = FakeBrowser(exc)
        self.chromium = self

    def launch(self, **kwargs):
        return self.browser

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class Records(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record)


def scan_with(exc):
    """run_scan against an IP literal (no DNS) whose first page call raises ``exc``."""
    fake = FakePlaywright(exc)
    original = sync_api.sync_playwright
    sync_api.sync_playwright = lambda: fake
    handler = Records()
    scan_service.logger.addHandler(handler)
    try:
        scan = run_scan('http://93.184.216.34/')
    finally:
        sync_api.sync_playwright = original
        scan_service.logger.removeHandler(handler)
    return scan, handler.records, fake.browser


def _alive(pid):
    try:
        with open(f'/proc/{pid}/stat') as handle:
            return handle.read().rsplit(')', 1)[1].split()[0] != 'Z'
    except OSError:
        return False


def main():
    failures = []

    gone = [
        TargetClosedError('Page.evaluate: Target page, context or browser has been closed'),
        Exception('Page.screenshot: Target crashed'),
        Exception('Connection closed while reading from the driver'),
    ]
    not_gone = [ValueError('bad selector'), Exception('Timeout 30000ms exceeded.')]
    for exc in gone:
        if not _is_browser_gone(exc):
            failures.append(f'_is_browser_gone({exc!r}) is False, expected True')
    for exc in not_gone:
        if _is_browser_gone(exc):
            failures.append(f'_is_browser_gone({exc!r}) is True, expected False')

    # Browser closed mid-scan: a clean error, a warning, and no traceback.
    scan, records, browser = scan_with(
        TargetClosedError('Page.evaluate: Target page, context or browser has been closed'))
    if scan['status'] != 'error' or 'browser closed' not in (scan['error'] or ''):
        failures.append(f'closed browser gave status={scan["status"]!r} error={scan["error"]!r}')
    if any(r.levelno >= logging.ERROR or r.exc_info for r in records):
        failures.append('closed browser was logged at ERROR or with a traceback: '
                        + '; '.join(r.getMessage() for r in records))
    if browser.close_calls != 1:
        failures.append(f'browser.close() called {browser.close_calls} times, expected 1')

    # A genuine bug must still be logged loudly, with its traceback.
    scan, records, _ = scan_with(RuntimeError('boom'))
    if scan['status'] != 'error' or scan['error'] != 'boom':
        failures.append(f'unexpected error gave status={scan["status"]!r} error={scan["error"]!r}')
    if not any(r.levelno == logging.ERROR and r.exc_info for r in records):
        failures.append('an unexpected exception was no longer logged with logger.exception')

    # The deadline kills the driver's descendants (the browser), not the driver itself.
    driver = subprocess.Popen(['sh', '-c', 'sleep 60 & wait'])
    try:
        for _ in range(50):
            if _process_descendants(driver.pid):
                break
            time.sleep(0.05)
        children = _process_descendants(driver.pid)
        if not children:
            failures.append('_process_descendants found no child of the fake driver')

        class Transport:
            class _proc:
                pid = driver.pid

        class FakePw:
            class _impl_obj:
                class _connection:
                    _transport = Transport

        timer, fired = _start_scan_deadline(FakePw, 0.2)
        if timer is None:
            failures.append('_start_scan_deadline did not arm with a known driver PID')
        else:
            if not fired.wait(5):
                failures.append('the deadline never fired')
            time.sleep(0.3)
            survivors = [pid for pid in children if _alive(pid)]
            if survivors:
                failures.append(f'browser stand-ins survived the deadline: {survivors}')
    finally:
        driver.kill()
        driver.wait()

    # No driver PID (private API moved): no deadline, and no crash either.
    timer, fired = _start_scan_deadline(object(), 0.1)
    if timer is not None or fired.is_set():
        failures.append('_start_scan_deadline armed without a driver PID')

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print(f'PASS: {len(gone) + len(not_gone)} classification + 2 run_scan teardown '
          f'+ 2 deadline cases')


if __name__ == '__main__':
    main()
