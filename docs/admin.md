# Operator console

The operator console at `/admin` shows who uses the site, manages accounts, and reports
how the deployment is configured. It runs in its own `admin` container, separate from
the public `web` process, and it is reachable only from your LAN or Tailscale unless you
put it behind Cloudflare Access.

## What it shows

| Section | Contents |
|---|---|
| Activity | Requests in the last 24 hours (requests, unique IPs, uploads, errors, error rate, countries, an hourly chart, top paths, IPs and countries), and every request in a window of 1, 3, 7, 14 or 30 days, 25 to 200 per page. |
| Accounts | Account settings (whether accounts are on, the encryption key, providers, redirect base, user cap and shared-key policy), and every account with its provider, creation date, last sign-in and saved keys. You can disable, enable or delete an account. |
| Sources | Which intelligence providers have an API key, and the environment variable that supplied it. Key values are never shown. |
| System | The process role, admin access mode, storage backend, cookie and accounts settings, the abuse guard, the networks the console accepts, and the item count, size and newest record of each data store. |

The console does not approve abuse.ch submissions. Those wait in a queue until an
operator runs `scripts/manage_submissions.py`.

## Two processes

The same image runs twice. `docker-compose.yml` starts `web` with
`NEXUSTRACE_ROLE=public` and `admin` with `NEXUSTRACE_ROLE=admin` on port 5051. The admin
blueprint is registered only when the role is `admin`, so the public process has no
`/admin` route at all; setting `ADMIN_TOKEN` there does not add one. Any role other than
`public` or `admin` refuses to start.

## Open the console

1. Set `ADMIN_TOKEN` in `.env` to a long random value:

   ```sh
   python3 -c "import secrets; print(secrets.token_urlsafe(32))"
   ```

1. Restart the stack:

   ```sh
   docker compose up -d
   ```

1. From a device on your LAN or Tailscale, open `http://<host>:5051/admin` and sign in
   with the token.

The token is accepted from the sign-in form, which exchanges it for a session cookie, or
from an `X-Admin-Token` header for scripts. It is never read from the query string. A
session lasts at most 12 hours, and changing `ADMIN_TOKEN` signs out every session.

With none of `ADMIN_TOKEN`, `ADMIN_EMAILS`, `CF_ACCESS_TEAM_DOMAIN` and `CF_ACCESS_AUD`
set, every console path returns 404, the same as an unrouted path.

## Who can reach it

The public site has no route to the console: nginx forwards nothing under `/admin`, so
`https://<your domain>/admin` is an ordinary 404.

In the default LAN mode the console also checks every request itself. It answers only a
direct connection from an address in `ADMIN_NETWORKS`, and returns 404 for anything that
carries proxy or Cloudflare headers. By default `ADMIN_NETWORKS` covers the private
ranges, loopback and Tailscale. To narrow it, list the networks you use:

```sh
ADMIN_NETWORKS=192.168.1.0/24,100.64.0.0/10
```

The console has its own session cookie, so signing in or out of an account on the
public site never signs you out of the console. Because the console is reached over
plain HTTP, its cookie is not HTTPS-only. If you put the console behind HTTPS, set
`ADMIN_SECURE_COOKIES=true`.

## Cloudflare Access mode

To publish the console through Cloudflare instead, set both `CF_ACCESS_TEAM_DOMAIN` and
`CF_ACCESS_AUD`, and list the allowed addresses in `ADMIN_EMAILS`. nginx ships with no
`/admin` route, so you also have to add one.

In this mode the network check is off and every request needs a valid, signed Access
JWT whose `email` claim is in `ADMIN_EMAILS`. `ADMIN_TOKEN` and existing token sessions
stop working, and the plaintext `Cf-Access-Authenticated-User-Email` header is never
trusted. Setting only one of the two `CF_ACCESS_*` variables, or leaving `ADMIN_EMAILS`
empty, denies everyone. To recover from a lockout, unset both `CF_ACCESS_*` variables and
restart to fall back to `ADMIN_TOKEN`.

## Manage accounts

On the **Accounts** page:

- **Disable** signs the account out on its next request and blocks sign-in. Its saved
  keys stay in place.
- **Enable** reverses a disable.
- **Delete** removes the account and every key it saved. Type the account ID to confirm.

The same actions are available from the command line with `scripts/manage_accounts.py`;
see [Accounts](accounts.md).
