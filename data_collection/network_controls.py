import logging
import os
from typing import Set
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


def _load_allowed_domains_from_env() -> Set[str]:
    raw = os.getenv("SECURE_SCRAPER_ALLOWED_DOMAINS", "")
    return {d.strip().lower() for d in raw.split(",") if d.strip()}


def is_domain_allowed(url: str) -> bool:
    """Comprueba si el dominio de una URL está dentro de la allowlist.

    Basado en la variable de entorno SECURE_SCRAPER_ALLOWED_DOMAINS.
    """
    allowed = _load_allowed_domains_from_env()
    if not allowed:
        logger.warning("No allowed domains configured for secure scraper")
        return False

    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return False

    # Coincidencia sencilla por dominio (incluye subdominios)
    for d in allowed:
        if hostname == d or hostname.endswith("." + d):
            return True

    logger.info("Domain %s not in allowed list", hostname)
    return False
