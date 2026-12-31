import logging
import logging.handlers
import os
import re

# Query parameters that carry a credential in the providers' URLs (VPNapi ?key=,
# IPinfo ?token=, IP2Location ?key=, ...). A requests exception's text includes the full
# URL, so `logger.error(f"... failed: {e}")` wrote the key into every log line.
_SECRET_PARAM = re.compile(
    r'([?&;](?:key|token|api_?key|apikey|auth|auth_?key|access_?token|secret|password)=)'
    r'[^&\s\'"#;]+',
    re.IGNORECASE)
_SECRET_ENV = re.compile(r'(?:KEY|TOKEN|SECRET|PASSWORD)$')
REDACTED = '[REDACTED]'


class RedactSecrets(logging.Filter):
    """Mask credentials in a log record before any handler writes it: credential query
    parameters, and the literal value of every *_KEY/_TOKEN/_SECRET/_PASSWORD
    environment variable, so a key that shows up some other way is caught as well.

    Attached to the handlers rather than a logger because a logger's filters only see
    records created on that logger, and these come from every service module."""

    def __init__(self, environ=None):
        super().__init__()
        environ = os.environ if environ is None else environ
        # Short values would mask ordinary words; real provider keys are far longer.
        self._values = sorted(
            {v for k, v in environ.items() if _SECRET_ENV.search(k) and v and len(v) >= 8},
            key=len, reverse=True)

    def redact(self, text):
        text = _SECRET_PARAM.sub(r'\1' + REDACTED, text)
        for value in self._values:
            if value in text:
                text = text.replace(value, REDACTED)
        return text

    def filter(self, record):
        try:
            message = record.getMessage()
            redacted = self.redact(message)
            if redacted != message:
                record.msg, record.args = redacted, None
            if record.exc_info and not record.exc_text:
                record.exc_text = logging.Formatter().formatException(record.exc_info)
            if record.exc_text:
                record.exc_text = self.redact(record.exc_text)
        except Exception:
            # Never drop a log line because redaction failed.
            pass
        return True


def install_redaction(logger=None):
    """Add one RedactSecrets to every handler on ``logger`` (the root by default)."""
    logger = logging.getLogger() if logger is None else logger
    for handler in logger.handlers:
        if not any(isinstance(f, RedactSecrets) for f in handler.filters):
            handler.addFilter(RedactSecrets())


def setup_logging(app):
    if not os.path.exists('logs'):
        os.makedirs('logs')

    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(),
            logging.handlers.RotatingFileHandler(
                'logs/app.log',
                maxBytes=10485760,  # 10MB
                backupCount=5
            )
        ]
    )
    install_redaction()

    if app.debug:
        logging.getLogger('werkzeug').setLevel(logging.INFO)
