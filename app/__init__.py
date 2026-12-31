from flask import Flask
from dotenv import load_dotenv
import os
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

load_dotenv()


def create_app():
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    app = Flask(
        __name__,
        static_folder=os.path.join(project_root, 'static'),
        static_url_path='/static',
        template_folder=os.path.join(project_root, 'templates')
    )

    # Trust exactly one upstream hop (nginx), and only for the headers nginx.conf itself
    # sets: X-Forwarded-For and X-Forwarded-Proto. nginx already passes the original Host
    # through, and it forwards any X-Forwarded-Host or X-Forwarded-Prefix the client sent
    # untouched, so trusting those let a visitor choose the host and path prefix of every
    # generated URL: `X-Forwarded-Prefix: //evil.example` turned a redirect into one off-site.
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

    secret_key = os.getenv('SECRET_KEY')
    if not secret_key or secret_key == 'your-secret-key-here':
        logger.warning(
            'SECRET_KEY is not set or is the default placeholder. '
            'Sessions will break on restart. Set SECRET_KEY in your .env file.'
        )
        secret_key = os.urandom(32).hex()
    app.config['SECRET_KEY'] = secret_key

    secure_cookies = os.getenv('SECURE_COOKIES', 'false').lower() == 'true'

    # The admin console is reached over plain HTTP on the LAN or Tailscale, where an
    # HTTPS-only cookie is never stored and sign-in silently fails, so it takes its own
    # setting. Its own cookie name keeps a public-site sign-in or sign-out, which clears
    # the whole session, from also ending an admin session on the same host.
    from app.routes import ROLE_ADMIN as _ROLE_ADMIN, resolve_role
    if resolve_role() == _ROLE_ADMIN:
        secure_cookies = os.getenv('ADMIN_SECURE_COOKIES', 'false').lower() == 'true'
        app.config['SESSION_COOKIE_NAME'] = 'nexustrace_admin'

    app.config['SESSION_COOKIE_SECURE'] = secure_cookies
    app.config['SESSION_COOKIE_HTTPONLY'] = True
    app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
    # Only an account sign-in makes the session permanent, so this is how long the cookie
    # of a signed-in visitor lives; accounts.current_user() also ends the sign-in at 24 h.
    from app.utils.accounts import SESSION_LIFETIME_SECONDS
    app.config['PERMANENT_SESSION_LIFETIME'] = SESSION_LIFETIME_SECONDS
    app.config['SESSION_REFRESH_EACH_REQUEST'] = True

    app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024  # 50 MB max upload
    app.config['SEND_FILE_MAX_AGE_DEFAULT'] = 31536000  # 1 year
    app.config['WTF_CSRF_ENABLED'] = True
    app.config['WTF_CSRF_TIME_LIMIT'] = 3600  # 1 hour

    from flask_wtf.csrf import CSRFProtect
    csrf = CSRFProtect(app)

    from flask_talisman import Talisman

    # CyberChef needs eval and blob: workers, and its blueprint sends its own looser
    # policy (app/services/cyberchef.py), so neither is allowed here. Lookups run on the
    # server, so the browser only ever connects to this origin.
    csp = {
        'default-src': "'self'",
        'script-src': [
            "'self'",
            "'unsafe-inline'",  # templates still carry inline <script> blocks
        ],
        'style-src': [
            "'self'",
            "'unsafe-inline'",  # inline <style> blocks and style attributes
        ],
        'img-src': [
            "'self'",
            "data:",
            "blob:",
            "https:",  # urlscan.io screenshots and favicons of scanned sites
        ],
        'font-src': [
            "'self'",
            "data:",  # fonts are self-hosted under /static/fonts
        ],
        'connect-src': "'self'",
        'object-src': "'none'",
        'base-uri': "'self'",
        'frame-ancestors': "'self'",  # the /cyberchef page frames /cyberchef_app
        'form-action': "'self'",
    }

    # Kept on the app so a blueprint can override the policy per view (see cyberchef.py).
    app.talisman = Talisman(
        app,
        force_https=False,  # Set to True in production with HTTPS
        strict_transport_security=False,
        content_security_policy=csp,
        # Deliberately NO nonce directive: a nonce in script-src makes browsers
        # IGNORE 'unsafe-inline', which would block this app's many inline
        # <script> blocks. Hardening path is external JS files, then nonces.
        referrer_policy='strict-origin-when-cross-origin',
        permissions_policy={
            'geolocation': '()',
            'microphone': '()',
            'camera': '()',
        },
        x_content_type_options=True,
        x_xss_protection=True,
        session_cookie_secure=secure_cookies,
        session_cookie_http_only=True,
    )

    from app.routes import ROLE_ADMIN, admin_rules, register_routes
    register_routes(app)

    from app.utils.location_summary import reporting_sources, summarize
    app.jinja_env.globals.update(location_summary=summarize, location_sources=reporting_sources)

    # register_routes() already skips the admin blueprint on the public role. This
    # re-checks the built url_map, so an admin route smuggled onto some other blueprint
    # cannot quietly ship to the internet-facing process: absence is the whole control,
    # and it is worth asserting rather than assuming.
    if app.config['NEXUSTRACE_ROLE'] != ROLE_ADMIN:
        exposed = admin_rules(app)
        if exposed:
            raise RuntimeError(
                'refusing to start: the public role registered admin routes '
                f'{exposed}. Serve these from a NEXUSTRACE_ROLE=admin process bound '
                'to loopback instead.'
            )

    # The enrichment API authenticates with X-API-Key instead of CSRF.
    from app.routes.enrichment_routes import enrichment_bp
    csrf.exempt(enrichment_bp)

    from app.services import setup_services
    setup_services(app)

    from app.utils import setup_utils
    setup_utils(app)

    app.csrf = csrf

    # Probe blocking and per-IP throttling for the internet-facing process. Installed before
    # the activity log so its before_request runs first; the short-circuited response still
    # passes through activity's after_request and is recorded.
    if app.config['NEXUSTRACE_ROLE'] != ROLE_ADMIN:
        try:
            from app.utils import abuse_guard
            abuse_guard.install(app)
        except Exception:
            logger.exception('Abuse guard is disabled: install failed')

    # Request activity log. There is no authentication on the browser routes and the
    # deployment is publicly reachable through a Cloudflare Tunnel, so this is the only
    # record of who used the app and what they did. Imported and installed defensively:
    # visibility is worth having, but never at the cost of serving traffic.
    try:
        from app.utils import activity
        activity.install(app)
    except Exception:
        logger.exception('Activity logging is disabled: install failed')

    # Static files are served with a 1-year cache, so templates append
    # ?v={{ asset_v }}; the version changes on any CSS/JS edit and forces a fresh
    # fetch in both the browser and the service worker.
    @app.context_processor
    def inject_asset_version():
        bust_files = [
            os.path.join(project_root, 'static', 'css', 'tailwind.css'),
            os.path.join(project_root, 'static', 'css', 'styles.css'),
            os.path.join(project_root, 'static', 'css', 'app.css'),
            os.path.join(project_root, 'static', 'css', 'console.css'),
            os.path.join(project_root, 'static', 'js', 'shell.js'),
            os.path.join(project_root, 'static', 'js', 'mobile.js'),
            os.path.join(project_root, 'static', 'js', 'ui.js'),
        ]
        try:
            version = str(int(max(os.path.getmtime(f) for f in bust_files if os.path.exists(f))))
        except (OSError, ValueError):
            version = '1'
        return {'asset_v': version}

    @app.context_processor
    def inject_account():
        from app.utils import accounts
        on = accounts.enabled()
        return {'accounts_enabled': on,
                'current_account': accounts.current_user() if on else None}

    from app.utils import accounts as _accounts, oauth as _oauth
    if _accounts.enabled() and not _oauth.redirect_base():
        # Behind cloudflared and nginx the fallback URL says http://, which the providers
        # reject, so sign-in would show up in the nav and then fail on every attempt.
        logger.warning(
            'Accounts are on but OAUTH_REDIRECT_BASE is not set; sign-in will fail behind '
            'a TLS-terminating proxy')

    # Prevent HTML pages from being cached so CSRF tokens are never served stale
    @app.after_request
    def set_cache_control(response):
        if 'text/html' in response.content_type:
            response.cache_control.no_store = True
            response.cache_control.no_cache = True
            response.cache_control.private = True
        return response

    from flask_wtf.csrf import CSRFError
    from flask import redirect, url_for, flash

    @app.errorhandler(CSRFError)
    def handle_csrf_error(e):
        logger.warning('CSRF validation failed: %s', e.description)
        flash('Your session expired. Please try again.', 'warning')
        return redirect(url_for('home.home'), 303)

    from flask import render_template, request as _request
    from werkzeug.exceptions import HTTPException

    error_pages = {
        404: ('Page not found', 'Nothing lives at this address. Check the link, or start a new search.'),
        405: ('Method not allowed', 'This address does not accept that kind of request.'),
        500: ('Something went wrong', 'The page failed to load. Try again in a minute.'),
    }

    # Werkzeug's bare HTML error pages have no header, footer or way back. API callers
    # keep the plain responses they already parse. An unhandled exception reaches this
    # as an InternalServerError once Flask has logged it.
    @app.errorhandler(HTTPException)
    def handle_http_error(e):
        page = error_pages.get(e.code)
        if page is None or _request.path.startswith('/api/'):
            return e
        try:
            response = app.make_response(
                (render_template('error.html', title=page[0], description=page[1]), e.code))
        except Exception:
            logger.exception('error page failed to render')
            return e
        if getattr(e, 'valid_methods', None):
            response.headers['Allow'] = ', '.join(e.valid_methods)
        return response

    return app
