import csv
import json
import logging
from pathlib import Path
from typing import Iterable, Dict, Any

logger = logging.getLogger(__name__)


def parse_log_file(path: str, fmt: str = "auto") -> Iterable[Dict[str, Any]]:
    """Parsea un archivo de logs en formato CSV o JSON.

    - fmt="csv" fuerza CSV.
    - fmt="json" fuerza JSON (línea por línea o array).
    - fmt="auto" intenta detectar a partir de la extensión.

    Devuelve un iterable de diccionarios listos para pasar a normalización.
    """
    p = Path(path)
    if not p.is_file():
        logger.error("Log file does not exist: %s", path)
        raise FileNotFoundError(path)

    if fmt == "auto":
        ext = p.suffix.lower()
        if ext in {".csv"}:
            fmt = "csv"
        elif ext in {".json", ".jsonl"}:
            fmt = "json"
        else:
            logger.error("Unable to auto-detect log format for file: %s", path)
            raise ValueError("Unsupported or unknown log format")

    if fmt == "csv":
        return _parse_csv(p)
    if fmt == "json":
        return _parse_json(p)

    logger.error("Unsupported format requested: %s", fmt)
    raise ValueError("Unsupported log format")


def _parse_csv(path: Path) -> Iterable[Dict[str, Any]]:
    logger.info("Parsing CSV log file: %s", path)
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            yield dict(row)


def _parse_json(path: Path) -> Iterable[Dict[str, Any]]:
    logger.info("Parsing JSON log file: %s", path)
    with path.open("r", encoding="utf-8") as f:
        first_char = f.read(1)
        f.seek(0)
        if first_char == "[":
            data = json.load(f)
            if not isinstance(data, list):
                logger.error("JSON root is not a list in file: %s", path)
                raise ValueError("Expected list at JSON root")
            for item in data:
                if isinstance(item, dict):
                    yield item
                else:
                    logger.warning("Skipping non-dict JSON item in %s", path)
        else:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError as exc:
                    logger.warning("Skipping invalid JSON line in %s: %s", path, exc)
                    continue
                if isinstance(obj, dict):
                    yield obj
                else:
                    logger.warning("Skipping non-dict JSON line in %s", path)
