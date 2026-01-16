"""Ejemplo de uso de SecureScraper para recolección controlada de información pública.

Uso:
    python collect_public_data.py https://example.com

Requiere configurar previamente SECURE_SCRAPER_ALLOWED_DOMAINS en el entorno.
"""

import argparse

from security_core import configure_logging
from data_collection import SecureScraper


def main() -> None:
    parser = argparse.ArgumentParser(description="Recolección controlada de información pública")
    parser.add_argument("url", help="URL a consultar (debe estar en la allowlist)")
    args = parser.parse_args()

    logger = configure_logging(__name__)
    scraper = SecureScraper()

    try:
        head_info = scraper.fetch_head(args.url)
    except Exception as exc:  # noqa: BLE001
        logger.error("Error performing secure HEAD: %s", exc)
        raise SystemExit(1)

    logger.info("HEAD result: %s", head_info)


if __name__ == "__main__":  # pragma: no cover
    main()
