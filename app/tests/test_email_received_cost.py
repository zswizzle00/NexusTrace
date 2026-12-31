"""received_chain must not parse every Received header to keep the last 50.

With policy.default, msg.get_all('Received') built a parsed header object for each one.
A 1 MB message of 32,000 Received lines cost about 190 MB and 1.5 s per call (twice per
analysis), and /email_analysis takes uploads up to 50 MB, enough to run the container out
of memory. raw_items() reads the raw values instead.
"""
import os
import sys
import time
import tracemalloc

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from app.utils import email_parse  # noqa: E402

failures = []
cases = 0


def check(condition, message):
    global cases
    cases += 1
    if not condition:
        failures.append(message)


def main():
    raw = (b'From: a@example.com\r\n'
           + b'Received: from relay.example ([198.51.100.1])\r\n' * 32000
           + b'Received: from mx.example.net (mx.example.net [192.0.2.5])\r\n'
             b'\tby mail.example.com with ESMTPS; Tue, 1 Dec 2026 10:00:00 +0000\r\n'
           + b'\r\nbody\r\n')
    msg = email_parse.parse_message(raw)

    tracemalloc.start()
    start = time.monotonic()
    hops = email_parse.received_chain(msg)
    took = time.monotonic() - start
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    check(peak < 32 * 1024 * 1024, f'received_chain peaked at {peak // (1024 * 1024)} MB')
    check(took < 1.0, f'received_chain took {took:.2f}s')
    check(len(hops) == email_parse.MAX_RECEIVED_HOPS, f'{len(hops)} hops kept')
    first = hops[0] if hops else {}
    check(first == {'from_host': 'mx.example.net', 'by_host': 'mail.example.com',
                    'ip': '192.0.2.5', 'timestamp': 'Tue, 1 Dec 2026 10:00:00 +0000'},
          f'the folded oldest hop parsed as {first}')

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print(f'PASS: {cases} cases')


if __name__ == '__main__':
    main()
