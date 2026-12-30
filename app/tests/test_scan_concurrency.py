"""At most MAX_CONCURRENT_SCANS URL scans run at once; the next one is refused.

Each scan launches its own Chromium (several hundred MB) and production serves eight
request threads, so eight concurrent /url_scan posts started eight browsers. No Chromium
here: sync_playwright is a fake whose launch() blocks until the test releases it.
"""
import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import playwright.sync_api as sync_api

from app import create_app
from app.routes import scan_routes
from app.services import scan_service
from app.services.scan_service import MAX_CONCURRENT_SCANS, ScannerBusy, run_scan

failures = []
cases = 0


def check(condition, message):
    global cases
    cases += 1
    if not condition:
        failures.append(message)


class Stop(Exception):
    """Ends a fake scan once it has been released."""


class BlockingPlaywright:
    def __init__(self, entered, release):
        self.entered, self.release = entered, release
        self.chromium = self

    def launch(self, **kwargs):
        self.entered.release()
        self.release.wait(10)
        raise Stop('released')

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def main():
    entered = threading.Semaphore(0)
    release = threading.Event()
    original = sync_api.sync_playwright
    sync_api.sync_playwright = lambda: BlockingPlaywright(entered, release)
    threads = []
    try:
        for _ in range(MAX_CONCURRENT_SCANS):
            thread = threading.Thread(target=lambda: _swallow(run_scan, 'http://93.184.216.34/'))
            thread.start()
            threads.append(thread)
        for _ in range(MAX_CONCURRENT_SCANS):
            check(entered.acquire(timeout=10), 'a scan never reached its browser launch')

        try:
            run_scan('http://93.184.216.34/')
            check(False, f'scan {MAX_CONCURRENT_SCANS + 1} ran while every slot was taken')
        except ScannerBusy:
            check(True, '')

        # An unsafe URL is refused by the guard first and needs no slot.
        scan = run_scan('http://127.0.0.1/')
        check(scan['status'] == 'error', 'an unsafe URL was not refused while the scanner was busy')

        app = create_app()
        app.config['WTF_CSRF_ENABLED'] = False
        client = app.test_client()
        r = client.post('/url_scan', data={'url': 'http://93.184.216.34/'})
        check(r.status_code == 302 and r.headers['Location'].endswith('/url_scan'),
              f'a busy /url_scan answered {r.status_code} {r.headers.get("Location")}')
        saved = scan_routes.run_scan
    finally:
        release.set()
        for thread in threads:
            thread.join(10)
        sync_api.sync_playwright = original

    # Slots come back once the running scans end, error or not.
    entered = threading.Semaphore(0)
    release = threading.Event()
    release.set()
    sync_api.sync_playwright = lambda: BlockingPlaywright(entered, release)
    try:
        for _ in range(MAX_CONCURRENT_SCANS + 1):
            try:
                scan = run_scan('http://93.184.216.34/')
                check(scan['status'] == 'error', 'a released fake scan did not end as an error')
            except ScannerBusy:
                check(False, 'a slot was not released after its scan ended')
    finally:
        sync_api.sync_playwright = original
    check(scan_service._scan_slots._value == MAX_CONCURRENT_SCANS, 'slots leaked')

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print(f'PASS: {cases} cases')


def _swallow(fn, *args):
    try:
        fn(*args)
    except Exception:
        pass


if __name__ == '__main__':
    main()
