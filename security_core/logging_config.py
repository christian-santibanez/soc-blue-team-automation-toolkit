import logging
import os
from typing import Optional


def configure_logging(name: Optional[str] = None) -> logging.Logger:
    """Configura un logger con formato estructurado sencillo.

    - Lee LOG_LEVEL de variables de entorno (por defecto INFO).
    - Devuelve un logger listo para usar.
    """
    level_name = os.getenv("LOG_LEVEL", "INFO").upper()
    level = getattr(logging, level_name, logging.INFO)

    logging.basicConfig(
        level=level,
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    )

    logger = logging.getLogger(name)
    logger.debug("Logging configured with level %s", level_name)
    return logger
