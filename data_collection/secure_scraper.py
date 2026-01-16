import logging
import os
from typing import Dict, Any, Optional

import requests

from .input_validation import validate_url
from .network_controls import is_domain_allowed

logger = logging.getLogger(__name__)


class SecureScraper:
    """Scraper HTTP muy limitado y orientado a defensa.

    - Valida URL.
    - Aplica allowlist de dominios.
    - Respeta timeouts configurables.
    - Pensado para obtener metadatos básicos (cabeceras, estado, longitud).
    """

    def __init__(self, timeout: Optional[int] = None) -> None:
        if timeout is None:
            env_timeout = os.getenv("SECURE_SCRAPER_TIMEOUT", "5")
            try:
                timeout = int(env_timeout)
            except ValueError:
                timeout = 5
        self.timeout = timeout

    def fetch_head(self, url: str) -> Dict[str, Any]:
        """Realiza una petición HEAD segura y devuelve metadatos básicos.

        No descarga el body completo para reducir impacto y riesgos.
        """
        if not validate_url(url):
            raise ValueError("Invalid URL")
        if not is_domain_allowed(url):
            raise PermissionError("Domain not allowed by SECURE_SCRAPER_ALLOWED_DOMAINS")

        logger.info("Secure HEAD request to %s", url)
        resp = requests.head(url, timeout=self.timeout, allow_redirects=True)
        return {
            "url": resp.url,
            "status_code": resp.status_code,
            "headers": dict(resp.headers),
        }

    def fetch_limited_get(self, url: str, max_bytes: int = 4096) -> Dict[str, Any]:
        """Realiza una petición GET limitada.

        - Descarga como máximo `max_bytes` del body.
        - Útil para banner grabbing ligero u obtención de pequeños documentos.
        """
        if not validate_url(url):
            raise ValueError("Invalid URL")
        if not is_domain_allowed(url):
            raise PermissionError("Domain not allowed by SECURE_SCRAPER_ALLOWED_DOMAINS")

        logger.info("Secure limited GET request to %s (max %d bytes)", url, max_bytes)
        resp = requests.get(url, timeout=self.timeout, stream=True)
        content = b""
        try:
            for chunk in resp.iter_content(chunk_size=1024):
                if chunk:
                    content += chunk
                if len(content) >= max_bytes:
                    break
        finally:
            resp.close()

        return {
            "url": resp.url,
            "status_code": resp.status_code,
            "headers": dict(resp.headers),
            "content_snippet": content[:max_bytes],
        }
