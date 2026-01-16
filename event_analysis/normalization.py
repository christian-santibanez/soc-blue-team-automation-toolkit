import logging
from typing import Iterable, Dict, Any, List

logger = logging.getLogger(__name__)


COMMON_FIELD_MAPPING = {
    # ejemplos de mapeo de campos frecuentes
    "src_ip": ["src_ip", "source_ip", "client_ip"],
    "dst_ip": ["dst_ip", "dest_ip", "destination_ip", "server_ip"],
    "src_port": ["src_port", "source_port", "client_port"],
    "dst_port": ["dst_port", "dest_port", "destination_port", "server_port"],
    "timestamp": ["timestamp", "time", "@timestamp", "date"],
    "action": ["action", "event_action", "decision"],
}


def normalize_events(events: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Normaliza una lista de eventos a un conjunto de campos comunes.

    - Intenta mapear campos heterogéneos a nombres estándar definidos en
      COMMON_FIELD_MAPPING.
    - No elimina campos originales; añade campos normalizados.
    - Devuelve una lista en memoria para facilitar su uso con pandas u otros.
    """
    normalized = []
    for event in events:
        norm_event = dict(event)
        for target, candidates in COMMON_FIELD_MAPPING.items():
            if target in norm_event and norm_event[target] not in ("", None):
                continue
            for c in candidates:
                if c in event and event[c] not in ("", None):
                    norm_event[target] = event[c]
                    break
        normalized.append(norm_event)

    logger.info("Normalized %d events", len(normalized))
    return normalized
