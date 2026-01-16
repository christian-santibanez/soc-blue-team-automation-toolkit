import os
from typing import Optional


def get_secret(name: str, default: Optional[str] = None) -> Optional[str]:
    """Obtiene un secreto desde variables de entorno.

    Este helper existe para centralizar el acceso a secretos y facilitar
    su sustitución por un gestor de secretos corporativo en el futuro.
    """
    return os.getenv(name, default)
