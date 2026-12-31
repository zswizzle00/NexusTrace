# Security Policy

## Supported Versions

Only the current `latest-version` branch, which is what nexustrace.net runs, receives
security fixes. There are no versioned releases or backports.

## Reporting a Vulnerability

**Do not open a public issue for a vulnerability.** Email the maintainer instead:

- **Email:** zackmckone@icloud.com
- **Subject:** Security Vulnerability in NexusTrace

Please include what the issue is, how to reproduce it, what an attacker gains, and any fix
you suggest. This is a one-person project, so these are aims rather than guarantees: an
acknowledgement within a few days, and a fix as soon as one is practical, sooner for
anything that exposes stored data or credentials. With your permission you will be
credited in the commit or pull request that fixes it.

Please test only against your own instance (see the README for running one), never
against nexustrace.net, and do not run automated scanners against the live site.

## What the App Does Today

These are the controls that exist in the code, so you can judge them rather than take a
checklist on trust.

- **CSRF:** Flask-WTF protects every state-changing browser route. The enrichment API is
  exempt and authenticates with an `X-API-Key` header instead.
- **Security headers:** Flask-Talisman sends a Content Security Policy,
  `X-Content-Type-Options`, a referrer policy and a permissions policy. The policy still
  allows `'unsafe-inline'` scripts and styles because templates carry inline blocks;
  CyberChef's routes get a looser policy of their own. The app does not send HSTS; that
  is left to Cloudflare.
- **Sessions:** cookies are `HttpOnly` and `SameSite=Lax`, and `Secure` when
  `SECURE_COOKIES=true`. A sign-in lasts at most 24 hours.
- **Operator console:** registered only in a separate `NEXUSTRACE_ROLE=admin` process,
  answers only direct requests from private, loopback and Tailscale addresses, and needs
  `ADMIN_TOKEN` or a verified Cloudflare Access identity (see `docs/admin.md`).
- **URL scanner:** `app/utils/url_guard.py` refuses non-public targets on every request
  Chromium makes. It cannot pin DNS, so a rebinding race remains possible; egress
  filtering on the host is the complete fix.
- **Abuse limits:** per-IP throttling and probe blocking in nginx and in the app,
  per-provider rate limits on outbound lookups, a 50 MB request body limit, and a cap on
  the public abuse.ch submission queue. Nothing is sent to abuse.ch without an operator's
  approval.
- **Proxy headers:** the app trusts only the `X-Forwarded-For` and `X-Forwarded-Proto`
  headers that nginx sets.

## Known Gaps

- No automated security scanning runs in CI. The only workflow checks that `uv.lock` and
  `requirements.txt` agree. Dependabot raises pull requests for vulnerable dependencies,
  and `uvx pip-audit -r requirements.txt` is run by hand.
- No external audit or penetration test has been done.
- Most browser routes are anonymous by design, so the activity log, not authentication,
  is the record of who did what.

## How Fixes Are Published

There is no changelog and there are no release announcements. Security fixes land on
`latest-version` with a `fix(security)`, `fix(deps)` or similarly scoped commit message,
and are deployed from there. Watch the repository to follow them.

## Running Your Own Instance

- Keep API keys and `SECRET_KEY` in `.env`, which is never committed. Set a real
  `SECRET_KEY`; without one every restart signs everyone out.
- Put the app behind TLS and set `SECURE_COOKIES=true`.
- Publish only the reverse proxy to the network. If the app's own port is reachable,
  clients can set forwarded-IP headers themselves.
- Never route `/admin` through the public proxy.
- Rebuild the image regularly to pick up base-image and dependency fixes.
