"""Ejemplo de flujo de análisis básico de logs para un analista SOC.

Uso:
    python analyze_logs.py /ruta/al/log.json
"""

import argparse
from pathlib import Path

from security_core import configure_logging
from event_analysis import parse_log_file, normalize_events, find_basic_anomalies


def main() -> None:
    parser = argparse.ArgumentParser(description="Analiza logs y aplica detecciones básicas")
    parser.add_argument("log_file", help="Ruta al archivo de logs (CSV o JSON)")
    args = parser.parse_args()

    logger = configure_logging(__name__)

    log_path = Path(args.log_file)
    if not log_path.is_file():
        logger.error("Log file not found: %s", log_path)
        raise SystemExit(1)

    events_iter = parse_log_file(str(log_path))
    events_norm = normalize_events(events_iter)
    results = find_basic_anomalies(events_norm)

    logger.info("Noisy sources: %s", results["noisy_sources"])
    logger.info("Suspected port scans: %s", results["suspected_port_scans"])


if __name__ == "__main__":  # pragma: no cover
    main()
