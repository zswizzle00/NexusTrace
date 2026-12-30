"""/analyze must send each indicator to the reference that can answer it.

Two misclassifications shipped: a GUID matched the "event" branch and was looked up in
the Windows event encyclopedia as if it were an event ID, and any number of five or more
digits was treated as an AADSTS code, although Windows event IDs run to 65535 (10016,
the DCOM warning, is one). Unicode digits also matched \\d and went upstream as-is.

The upstream lookups are replaced with fakes, so nothing here touches the network.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from app import create_app
from app.routes import home_routes
from app.routes.home_routes import classify_indicator

failures = []
cases = 0


def check(condition, message):
    global cases
    cases += 1
    if not condition:
        failures.append(message)


CLASSIFY = [
    ('4624', 'ad_code'),
    ('1', 'ad_code'),
    ('10016', 'numeric'),          # DCOM event ID, also in AADSTS range: try both
    ('50126', 'numeric'),
    ('65535', 'numeric'),
    ('65536', 'azure_error'),      # above the 16-bit event ID range
    ('500011', 'azure_error'),
    ('7000215', 'azure_error'),
    ('AADSTS50058', 'azure_error'),
    ('aadsts700016', 'azure_error'),
    ('15551234567', 'unknown'),    # a phone number without +, not an AADSTS code
    ('123456789012345', 'unknown'),
    ('\u0661\u0662\u0663\u0664\u0665', 'user_agent'),  # Arabic-Indic digits are not an ID
    ('3f2504e0-4f89-11d3-9a0c-0305e82c3301', 'guid'),
    ('{3F2504E0-4F89-11D3-9A0C-0305E82C3301}', 'guid'),
    ('d41d8cd98f00b204e9800998ecf8427e', 'hash'),
    ('8.8.8.8', 'ip'),
    ('2001:4860:4860::8888', 'ip'),
    ('+14155550123', 'phone'),
    ('someone@example.com', 'identity_email'),
    ('example.com', 'domain'),
    ('https://example.com/x', 'url'),
    ('Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 'user_agent'),
]


def test_classification():
    for value, expected in CLASSIFY:
        got, _ = classify_indicator(value)
        check(got == expected, f'classify_indicator({value!r}) = {got!r}, expected {expected!r}')


EVENT_HIT = {'event_id': '10016', 'title': 'DCOM permission', 'summary': 'A DCOM thing.',
             'details_table': [], 'fields': ''}
EVENT_MISS = {'event_id': 'x', 'title': '', 'summary': '', 'details_table': [], 'fields': ''}
AZURE_HIT = {'error_code': 'AADSTS50126', 'title': 'Azure Error Code: AADSTS50126',
             'description': 'Invalid username or password.', 'solutions': [],
             'additional_info': '', 'error_type': 'Authentication', 'severity': 'Error'}
AZURE_MISS = dict(AZURE_HIT, description='No specific information found for error code X.')


def analyze(client, value, event, azure, calls):
    def fake_event(v):
        calls.append(('event', v))
        return event

    def fake_azure(v):
        calls.append(('azure', v))
        return azure

    home_routes.get_event_info, home_routes.get_azure_error_info = fake_event, fake_azure
    return client.post('/analyze', data={'indicator': value})


def test_routing():
    app = create_app()
    app.config['WTF_CSRF_ENABLED'] = False
    client = app.test_client()
    saved = (home_routes.get_event_info, home_routes.get_azure_error_info)
    try:
        calls = []
        r = analyze(client, '3f2504e0-4f89-11d3-9a0c-0305e82c3301', EVENT_HIT, AZURE_HIT, calls)
        check(r.status_code == 200 and calls == [],
              f'a GUID still reached an upstream lookup: {calls}')
        check('GUID' in r.get_data(as_text=True), 'the GUID no-results page does not say why')

        calls = []
        r = analyze(client, '10016', EVENT_HIT, AZURE_HIT, calls)
        check(calls == [('event', '10016')] and 'DCOM permission' in r.get_data(as_text=True),
              f'10016 did not resolve as an event ID first: {calls}')

        calls = []
        r = analyze(client, '50126', EVENT_MISS, AZURE_HIT, calls)
        check(calls == [('event', '50126'), ('azure', '50126')]
              and 'Invalid username or password.' in r.get_data(as_text=True),
              f'50126 did not fall back to the AADSTS lookup: {calls}')

        calls = []
        r = analyze(client, '50126', EVENT_MISS, AZURE_MISS, calls)
        check(r.status_code == 200 and 'No results' in r.get_data(as_text=True),
              'a number neither reference knows did not render the no-results page')

        calls = []
        analyze(client, '500011', EVENT_HIT, AZURE_HIT, calls)
        check(calls == [('azure', '500011')], f'500011 was not sent to the AADSTS lookup only: {calls}')

        calls = []
        analyze(client, '4624', EVENT_HIT, AZURE_HIT, calls)
        check(calls == [('event', '4624')], f'4624 was not sent to the event lookup only: {calls}')

        calls = []
        r = analyze(client, '15551234567', EVENT_HIT, AZURE_HIT, calls)
        check(calls == [] and r.status_code == 200,
              f'an 11-digit number reached an upstream lookup: {calls}')
    finally:
        home_routes.get_event_info, home_routes.get_azure_error_info = saved


if __name__ == '__main__':
    test_classification()
    test_routing()
    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print(f'PASS: {cases} analyze classification cases')
