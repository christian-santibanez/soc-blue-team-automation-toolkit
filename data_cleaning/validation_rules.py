import logging
from typing import Dict, Any

logger = logging.getLogger(__name__)


def validate_row(row: Dict[str, Any]) -> bool:
    """Aplica reglas de validación simples a una fila de datos.

    Este es un punto de extensión: en cada SOC se pueden implementar
    reglas más específicas (por ejemplo, formato de email, IPs válidas, etc.).

    Por defecto:
    - Requiere que no esté completamente vacía.
    """
    if not any(v not in (None, "") for v in row.values()):
        logger.debug("Row rejected because it is effectively empty: %s", row)
        return False
    return True
