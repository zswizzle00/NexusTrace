"""Deployment files: what is published, and where.

* docker-compose.yml published the web container's 5050 on every host interface. Anyone
  on the LAN then reached gunicorn without nginx and could send their own X-Forwarded-For
  and CF-Connecting-IP, which choose the address the rate limit, ban list and activity log
  see. Visitors reach it through nginx over app_network, so it publishes on loopback only.
* main.py's development server defaulted to 0.0.0.0.

Text checks only: no YAML parser is a dependency, and nothing here starts a container.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

failures = []


def service_block(compose, name):
    match = re.search(rf'^  {name}:\n(.*?)(?=^  \S|^\S|\Z)', compose, re.M | re.S)
    return match.group(1) if match else ''


def published_ports(block):
    ports = re.search(r'^    ports:\n((?:      .*\n|\s*#.*\n)+)', block, re.M)
    if not ports:
        return []
    return re.findall(r'^\s*-\s*"([^"]+)"', ports.group(1), re.M)


def main():
    with open(os.path.join(ROOT, 'docker-compose.yml'), encoding='utf-8') as handle:
        compose = handle.read()

    web = published_ports(service_block(compose, 'web'))
    if not web:
        failures.append('could not find the web service ports in docker-compose.yml')
    for mapping in web:
        if not mapping.startswith('127.0.0.1:'):
            failures.append(f'web publishes {mapping!r} beyond loopback')

    with open(os.path.join(ROOT, 'main.py'), encoding='utf-8') as handle:
        main_py = handle.read()
    default = re.search(r"os\.getenv\('FLASK_HOST',\s*'([^']*)'\)", main_py)
    if not default or default.group(1) != '127.0.0.1':
        failures.append(f'main.py FLASK_HOST default is {default.group(1) if default else None!r}')

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print('PASS: 2 deployment checks')


if __name__ == '__main__':
    main()
