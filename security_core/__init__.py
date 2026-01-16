"""Componentes núcleo de seguridad del toolkit.
Incluye configuración de logging y utilidades de gestión de secretos.
"""

from .logging_config import configure_logging
from .secrets_management import get_secret
