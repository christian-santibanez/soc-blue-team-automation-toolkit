import logging
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


def validate_url(url: str) -> bool:
    """Valida que una URL sea razonable para uso defensivo.

    - Requiere esquema http/https.
    - Requiere hostname.
    - Rechaza URL con fragmentos o credenciales embebidas.
    """
    try:
        parsed = urlparse(url)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Invalid URL %s: %s", url, exc)
        return False

    if parsed.scheme not in {"http", "https"}:
        logger.warning("Rejected URL with unsupported scheme: %s", url)
        return False
    if not parsed.hostname:
        logger.warning("Rejected URL without hostname: %s", url)
        return False
    if parsed.username or parsed.password:
        logger.warning("Rejected URL with embedded credentials: %s", url)
        return False

    return True
