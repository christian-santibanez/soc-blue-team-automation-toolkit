"""Módulo de análisis básico de eventos y registros para SOC.
Incluye utilidades para parsing de logs, normalización de campos y detecciones simples.
"""

from .log_parser import parse_log_file
from .normalization import normalize_events
from .anomaly_detection import find_basic_anomalies
