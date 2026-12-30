"""Route-level cases for the identity scan surface.

The absence case is the point: there is no listing route, by requirement. The e-mail and
scanner listings were removed precisely because anyone could browse other people's
submissions, and this surface enumerates a named person's accounts, so it must not
reintroduce the pattern.

No vendor engine runs: run_identity_scan is patched.
"""
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from app import create_app
from app.routes import identity_routes
from app.routes.identity_routes import detect_mode
from app.utils import activity, storage

failures = []
cases = 0


def check(condition, message):
    global cases
    cases += 1
    if not condition:
        failures.append(message)
    return bool(condition)


class Sandbox:
    def __enter__(self):
        self.previous_activity = activity.ACTIVITY_DIR
        self.previous_root = storage.LOCAL_ROOT
        self.dir = tempfile.mkdtemp(prefix='nt-identity-')
        activity.ACTIVITY_DIR = os.path.join(self.dir, 'activity')
        activity.reset_state()
        storage.LOCAL_ROOT = os.path.join(self.dir, 'data')
        storage.reset_cache()
        return self

    def __exit__(self, *exc):
        activity.ACTIVITY_DIR = self.previous_activity
        activity.reset_state()
        storage.LOCAL_ROOT = self.previous_root
        storage.reset_cache()
        shutil.rmtree(self.dir, ignore_errors=True)
        return False

    def seed(self, scan_id='11111111-1111-1111-1111-111111111111'):
        storage.store('identity').write_text(f'{scan_id}.json', json.dumps({
            'id': scan_id, 'target': 'alice', 'mode': 'username',
            'created_at': '2026-09-21T00:00:00Z', 'timed_out': False, 'error': None,
            'findings': [{'site': 'GitHub', 'url': 'https://github.com/alice',
                          'status': 'found', 'engines': ['sherlock', 'user-scanner'],
                          'category': 'dev', 'metadata': {}, 'reason': None}],
            'engines': {'sherlock': 'ok', 'user-scanner': 'ok'},
            'breach': None,
            'summary': {'checked': 1, 'found': 1, 'corroborated': 1, 'blocked': 0,
                        'unknown': 0},
        }))
        return scan_id

    def seed_record(self, scan_id, findings, summary=None):
        storage.store('identity').write_text(f'{scan_id}.json', json.dumps({
            'id': scan_id, 'target': 'alice', 'mode': 'username',
            'created_at': '2026-09-21T00:00:00Z', 'timed_out': False, 'error': None,
            'findings': findings,
            'engines': {'sherlock': 'ok', 'user-scanner': 'ok'},
            'breach': None,
            'summary': summary or {'checked': len(findings), 'found': 0,
                                   'corroborated': 0, 'blocked': 0, 'unknown': 0},
        }))
        return scan_id


def build():
    app = create_app()
    app.config['WTF_CSRF_ENABLED'] = False
    return app


def test_form_renders():
    with Sandbox():
        response = build().test_client().get('/identity_scan')
        check(response.status_code == 200,
              f'GET /identity_scan returned {response.status_code}')


def test_result_renders_and_shows_corroboration():
    with Sandbox() as box:
        scan_id = box.seed()
        response = build().test_client().get(f'/identity_scan/{scan_id}')
        body = response.get_data(as_text=True)
        check(response.status_code == 200,
              f'GET /identity_scan/<id> returned {response.status_code}')
        check('GitHub' in body, 'the result page does not render its finding')


def test_bad_id_is_404_not_500():
    with Sandbox():
        client = build().test_client()
        for bad in ('../../etc/passwd', 'nope', 'a' * 300):
            status = client.get(f'/identity_scan/{bad}').status_code
            check(status == 404, f'GET /identity_scan/{bad[:20]} returned {status}')


def test_there_is_no_listing_route():
    """A requirement, not an omission."""
    app = build()
    paths = {str(rule) for rule in app.url_map.iter_rules()}
    for path in paths:
        if path.startswith('/identity_scan'):
            check(path in ('/identity_scan', '/identity_scan/<scan_id>',
                           '/identity_scan/<scan_id>/delete'),
                  f'unexpected identity route {path!r}; no listing route may exist')


def test_delete_removes_the_record():
    with Sandbox() as box:
        scan_id = box.seed()
        client = build().test_client()
        check(client.post(f'/identity_scan/{scan_id}/delete').status_code in (302, 303),
              'delete did not redirect')
        check(client.get(f'/identity_scan/{scan_id}').status_code == 404,
              'the record survived deletion')


def test_dissent_is_not_rendered_as_corroboration():
    """A row where one engine found an account and the other did not must not carry the
    corroboration badge, and the dissent must be visible rather than silently dropped."""
    with Sandbox() as box:
        scan_id = box.seed_record('22222222-2222-2222-2222-222222222222', [{
            'site': 'GitHub', 'url': 'https://github.com/alice', 'status': 'found',
            'engines': ['sherlock', 'user-scanner'],
            'claims': {'sherlock': 'found', 'user-scanner': 'not_found'},
            'agreeing': ['sherlock'], 'category': 'dev', 'metadata': {},
            'reason': 'user-scanner reported not_found',
        }], summary={'checked': 1, 'found': 1, 'corroborated': 0, 'blocked': 0,
                     'unknown': 0})
        response = build().test_client().get(f'/identity_scan/{scan_id}')
        body = response.get_data(as_text=True)
        check(response.status_code == 200,
              f'GET /identity_scan/<id> returned {response.status_code}')
        check('corroborated: ' not in body,
              'a disagreeing row still rendered the corroboration badge')
        check('user-scanner reported not_found' in body,
              'the dissent text was not rendered on the row')


def test_unsafe_url_is_reguarded_on_read():
    """The result template trusts every writer normalised its URLs, but a record written
    before the scheme allowlist landed, or written by any future second writer, must not
    reach the page unguarded."""
    with Sandbox() as box:
        scan_id = box.seed_record('33333333-3333-3333-3333-333333333333', [{
            'site': 'Evil', 'url': 'javascript:alert(1)', 'status': 'found',
            'engines': ['sherlock'], 'category': None, 'metadata': {}, 'reason': None,
        }], summary={'checked': 1, 'found': 1, 'corroborated': 0, 'blocked': 0,
                     'unknown': 0})
        response = build().test_client().get(f'/identity_scan/{scan_id}')
        body = response.get_data(as_text=True)
        check(response.status_code == 200,
              f'GET /identity_scan/<id> returned {response.status_code}')
        check('href="javascript:' not in body,
              'an unsafe URL scheme already on disk reached the rendered page')


def test_busy_scanner_flashes_rather_than_500():
    with Sandbox():
        original = identity_routes.run_identity_scan

        def busy(*args, **kwargs):
            raise identity_routes.ScannerBusy('busy')

        identity_routes.run_identity_scan = busy
        try:
            response = build().test_client().post('/identity_scan',
                                                  data={'target': 'alice',
                                                        'mode': 'username'})
            check(response.status_code in (302, 303),
                  f'a busy scanner returned {response.status_code}, expected a redirect')
        finally:
            identity_routes.run_identity_scan = original


def test_negative_rows_are_collapsed_not_rendered():
    """A scan checks well over a thousand platforms and almost all answer negatively, so
    rendering every row buries the findings. Confirmed accounts and blocked sites show by
    default; everything else is counted and kept behind a disclosure.

    The counts still have to be right, because "this engine said no" and "this engine
    never checked" remain different claims.
    """
    with Sandbox() as box:
        def row(site, status):
            return {'site': site, 'url': f'https://{site.lower()}.test/a', 'status': status,
                    'engines': ['sherlock'], 'claims': {'sherlock': status},
                    'agreeing': ['sherlock'], 'category': None, 'metadata': {},
                    'reason': None}

        findings = [row('GitHub', 'found'), row('Reddit', 'blocked')]
        findings += [row(f'Neg{i}', 'not_found') for i in range(30)]
        findings += [row(f'Unk{i}', 'unknown') for i in range(5)]
        scan_id = box.seed_record('22222222-2222-2222-2222-222222222222', findings)

        body = build().test_client().get(f'/identity_scan/{scan_id}').get_data(as_text=True)
        # The header's menus are <details> too; the collapsed rows are the first in <main>.
        head = body[body.find('<main'):].split('<details')[0]

        check('GitHub' in head, 'a confirmed account was not shown by default')
        check('Reddit' in head,
              'a blocked site was hidden; refusing to answer is not a negative result')
        check('Neg0' not in head, 'a not_found row was rendered in the default view')
        check('Unk0' not in head, 'an unknown row was rendered in the default view')
        check('<details' in body, 'the remaining rows were dropped rather than collapsed')
        check('35 platforms with no account found' in ' '.join(body.split()),
              'the collapsed count is wrong or missing')


def test_mode_is_derived_from_the_target():
    """The form no longer asks. A username cannot contain '@' on any platform either
    engine checks, so the target says which mode it is, and asking the analyst to restate
    it was a way to get it wrong: Sherlock is username-only and user-scanner runs a
    different orchestrator per mode, so a mismatched answer scanned the wrong thing."""
    for target, want in (('alice', 'username'),
                         ('alice@example.com', 'email'),
                         ('a.b+tag@sub.example.co.uk', 'email'),
                         ('  bob@corp.test  ', 'email'),
                         ('not@an', 'username'),
                         ('@alice', 'username'),
                         ('alice@', 'username'),
                         ('', 'username')):
        got = detect_mode(target)
        check(got == want, f'detect_mode({target!r}) -> {got!r}, expected {want!r}')


def test_submitting_without_a_mode_field_still_works():
    """The form posts no `mode`, so the route must not depend on one."""
    with Sandbox():
        captured = {}
        original = identity_routes.run_identity_scan

        def fake(target, mode='username', **kwargs):
            captured['mode'] = mode
            return {'target': target, 'mode': mode, 'timed_out': False, 'error': None,
                    'findings': [], 'engines': {}, 'breach': None,
                    'summary': {'checked': 0, 'found': 0, 'corroborated': 0,
                                'blocked': 0, 'unknown': 0}}

        identity_routes.run_identity_scan = fake
        try:
            client = build().test_client()
            client.post('/identity_scan', data={'target': 'alice@example.com'})
            check(captured.get('mode') == 'email',
                  f'a posted e-mail address ran in {captured.get("mode")!r} mode')
            client.post('/identity_scan', data={'target': 'alice'})
            check(captured.get('mode') == 'username',
                  f'a posted username ran in {captured.get("mode")!r} mode')
        finally:
            identity_routes.run_identity_scan = original


def test_target_is_validated_before_the_worker_runs():
    """A 20,000-character string or a fragment of HTML went straight to the scanner
    worker and to Hudson Rock. Only a username or an e-mail address may reach them."""
    with Sandbox():
        calls = []
        original = identity_routes.run_identity_scan

        def fake(target, mode='username', **kwargs):
            calls.append(target)
            return {'target': target, 'mode': mode, 'timed_out': False, 'error': None,
                    'findings': [], 'engines': {}, 'breach': None,
                    'summary': {'checked': 0, 'found': 0, 'corroborated': 0,
                                'blocked': 0, 'unknown': 0}}

        identity_routes.run_identity_scan = fake
        try:
            client = build().test_client()
            for bad in ('a' * 20000,
                        'a' * 255,
                        'x' * 250 + '@example.com',
                        '<script>alert(1)</script>',
                        '<b>@example.com',
                        'two words',
                        '../../admin',
                        'alice?tab=repos',
                        '--mode',
                        'tab\there',
                        'nul\x00byte'):
                calls.clear()
                r = client.post('/identity_scan', data={'target': bad})
                check(r.status_code == 302 and not calls,
                      f'{bad[:40]!r} reached the scanner (status {r.status_code})')
            for good in ('alice', 'j.smith-99', 'a_b', 'jörg', 'a' * 254,
                         'a.b+tag@sub.example.co.uk'):
                calls.clear()
                client.post('/identity_scan', data={'target': good})
                check(calls == [good], f'{good[:40]!r} was rejected')
            form = client.get('/identity_scan').get_data(as_text=True)
            check('maxlength="254"' in form, 'the target input has no maxlength')
        finally:
            identity_routes.run_identity_scan = original


def main():
    test_form_renders()
    test_result_renders_and_shows_corroboration()
    test_bad_id_is_404_not_500()
    test_there_is_no_listing_route()
    test_delete_removes_the_record()
    test_dissent_is_not_rendered_as_corroboration()
    test_unsafe_url_is_reguarded_on_read()
    test_busy_scanner_flashes_rather_than_500()
    test_negative_rows_are_collapsed_not_rendered()
    test_mode_is_derived_from_the_target()
    test_submitting_without_a_mode_field_still_works()
    test_target_is_validated_before_the_worker_runs()

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print(f'PASS: {cases} cases')


if __name__ == '__main__':
    main()
