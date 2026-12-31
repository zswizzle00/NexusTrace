"""POST /api/cyberchef/recipes is open to any visitor with a session, and each recipe is
a shared file on disk. It used to accept any body the 50 MB request limit allowed, under
an unlimited number of names: a 5 MB body was saved as-is, so a loop could fill the data
volume. Bodies are now capped at MAX_RECIPE_BYTES and new names at MAX_RECIPES.

Runs against a temporary recipes directory (NEXUSTRACE_RECIPES_DIR).
"""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import logging

logging.disable(logging.CRITICAL)

failures = []
cases = 0


def check(condition, message):
    global cases
    cases += 1
    if not condition:
        failures.append(message)


def main():
    recipes = tempfile.mkdtemp(prefix='nt-recipes-')
    os.environ['NEXUSTRACE_RECIPES_DIR'] = recipes
    try:
        from app import create_app
        from app.routes import cyberchef_routes

        app = create_app()
        app.config['WTF_CSRF_ENABLED'] = False
        client = app.test_client()

        r = client.post('/api/cyberchef/recipes',
                        json={'name': 'big', 'blob': 'A' * (cyberchef_routes.MAX_RECIPE_BYTES + 1)})
        check(r.status_code == 413, f'oversized recipe answered {r.status_code}')
        check(os.listdir(recipes) == [], f'oversized recipe was written: {os.listdir(recipes)}')

        r = client.post('/api/cyberchef/recipes', json={'name': 'ok', 'recipe': 'From_Base64'})
        check(r.status_code == 200, f'a small recipe answered {r.status_code}')

        saved_cap = cyberchef_routes.MAX_RECIPES
        cyberchef_routes.MAX_RECIPES = 3
        try:
            for name in ('two', 'three'):
                client.post('/api/cyberchef/recipes', json={'name': name})
            r = client.post('/api/cyberchef/recipes', json={'name': 'four'})
            check(r.status_code == 507, f'a recipe past the cap answered {r.status_code}')
            check(not os.path.exists(os.path.join(recipes, 'four.json')),
                  'a recipe past the cap was written')
            r = client.post('/api/cyberchef/recipes', json={'name': 'ok', 'recipe': 'To_Hex'})
            check(r.status_code == 200, f'overwriting an existing recipe at the cap answered {r.status_code}')
        finally:
            cyberchef_routes.MAX_RECIPES = saved_cap
    finally:
        shutil.rmtree(recipes, ignore_errors=True)

    if failures:
        print('FAIL:')
        for line in failures:
            print('  ' + line)
        sys.exit(1)
    print(f'PASS: {cases} cases')


if __name__ == '__main__':
    main()
