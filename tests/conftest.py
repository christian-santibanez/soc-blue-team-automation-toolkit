"""Configuración de pytest para que los paquetes del toolkit sean importables.

Inserta la raíz del proyecto en sys.path para permitir imports como
`import event_analysis`, `import data_cleaning`, etc. desde los tests.
"""

import os
import sys
from pathlib import Path

# Ruta raíz del proyecto (directorio padre de tests/)
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
