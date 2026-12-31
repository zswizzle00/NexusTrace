"""Domain-matching regexes must stay linear on hostile text.

The domain pattern in iocs.py and email_parse.py repeated its label group with '+'. On a
run like 'a.a.a.a...' that never ends in a TLD, every start position consumed the whole
run before failing, so the cost was quadratic: a 40 KB run in an uploaded e-mail took 25 s
in extract_iocs, holding a request thread and the GIL. The same text reaches it from a
file's strings and from a scanned page. The repeat is now bounded at 126 labels, the most
a DNS name can have.

Timing bounds are deliberately loose (the fixed code takes well under a second here); the
old code missed them by an order of magnitude.
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from app.utils import email_parse  # noqa: E402
from app.utils.iocs import _DOMAIN_RE, extract_iocs  # noqa: E402

BUDGET_SECONDS = 3.0
failures = []
cases = 0


def check(condition, message):
    global cases
    cases += 1
    if not condition:
        failures.append(message)


def timed(fn):
    start = time.monotonic()
    result = fn()
    return result, time.monotonic() - start


def main():
    hostile = 'http://' + 'a.' * 20000 + '\n'           # 40 KB, no TLD at the end
    _, took = timed(lambda: extract_iocs(hostile))
    check(took < BUDGET_SECONDS, f'extract_iocs took {took:.1f}s on a 40 KB label run')

    _, took = timed(lambda: list(email_parse._DOMAINISH_RE.finditer('a.' * 20000)))
    check(took < BUDGET_SECONDS, f'_DOMAINISH_RE took {took:.1f}s on a 40 KB label run')

    # Behaviour on real text is unchanged.
    text = 'Visit example.com. Then sub.example.co.uk, e.g. foo, and mail.google.com/x?y=evil.ru'
    got = [m.group(0) for m in _DOMAIN_RE.finditer(text)]
    check(got == ['example.com', 'sub.example.co.uk', 'mail.google.com', 'evil.ru'],
          f'domain matches changed: {got}')
    long_name = '.'.join(['a'] * 40) + '.com'
    got = [m.group(0) for m in _DOMAIN_RE.finditer(long_name)]
    check(got == [long_name], f'a 41-label name no longer matches whole: {got}')

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print(f'PASS: {cases} regex DoS cases')


if __name__ == '__main__':
    main()
