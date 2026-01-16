"""Módulo de limpieza y validación de datos usados como evidencia.
Incluye utilidades para limpiar ficheros Excel y sanitizar contenido.
"""

from .excel_cleaner import load_and_clean_excel
from .sanitization import sanitize_text_cell
from .validation_rules import validate_row
