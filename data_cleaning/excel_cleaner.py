import logging
from pathlib import Path
from typing import List, Dict, Any, Optional

import pandas as pd

from .sanitization import sanitize_text_cell
from .validation_rules import validate_row

logger = logging.getLogger(__name__)


def load_and_clean_excel(path: str, sheet_name: Optional[str] = None) -> List[Dict[str, Any]]:
    """Carga un Excel y aplica limpieza básica y validaciones.

    - Elimina filas completamente vacías.
    - Elimina duplicados completos.
    - Sanitiza texto para reducir riesgos de Excel Injection.
    - Aplica reglas de validación por fila y descarta las inválidas.
    """
    p = Path(path)
    if not p.is_file():
        logger.error("Excel file does not exist: %s", path)
        raise FileNotFoundError(path)

    logger.info("Loading Excel file: %s", path)

    # pandas.read_excel con sheet_name=None devuelve un dict de DataFrames.
    # Para este toolkit asumimos por defecto la primera hoja (índice 0).
    effective_sheet = 0 if sheet_name is None else sheet_name
    df = pd.read_excel(p, sheet_name=effective_sheet)
    original_rows = len(df)

    df.dropna(how="all", inplace=True)
    df.drop_duplicates(inplace=True)

    logger.info("After dropping empty and duplicate rows: %d -> %d", original_rows, len(df))

    # Sanitizar celdas de texto
    for col in df.select_dtypes(include=["object"]).columns:
        df[col] = df[col].astype(str).map(sanitize_text_cell)

    cleaned_rows: List[Dict[str, Any]] = []
    for _, row in df.iterrows():
        record = row.to_dict()
        if validate_row(record):
            cleaned_rows.append(record)
        else:
            logger.debug("Dropping row that did not pass validation: %s", record)

    logger.info("Final cleaned rows: %d", len(cleaned_rows))
    return cleaned_rows
