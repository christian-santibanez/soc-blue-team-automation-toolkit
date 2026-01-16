import logging
from collections import Counter
from typing import List, Dict, Any

logger = logging.getLogger(__name__)


def find_basic_anomalies(events: List[Dict[str, Any]],
                         ip_threshold: int = 100,
                         port_scan_threshold: int = 20) -> Dict[str, Any]:
    """Aplica detecciones muy básicas y explicables sobre eventos normalizados.

    - Cuenta ocurrencias por `src_ip` y marca IPs con más de `ip_threshold` eventos.
    - Detecta posibles escaneos de puertos si una IP origen toca muchos `dst_port`.

    Devuelve un diccionario con resultados fáciles de revisar por un analista SOC.
    """
    src_ip_counts = Counter()
    src_ip_to_dst_ports = {}

    for ev in events:
        src_ip = ev.get("src_ip")
        dst_port = ev.get("dst_port")
        if src_ip:
            src_ip_counts[src_ip] += 1
            if dst_port:
                src_ip_to_dst_ports.setdefault(src_ip, set()).add(dst_port)

    noisy_sources = [
        {"src_ip": ip, "count": count}
        for ip, count in src_ip_counts.items()
        if count >= ip_threshold
    ]

    suspected_port_scans = []
    for ip, ports in src_ip_to_dst_ports.items():
        if len(ports) >= port_scan_threshold:
            suspected_port_scans.append({
                "src_ip": ip,
                "unique_dst_ports": len(ports),
            })

    logger.info(
        "Basic anomaly detection complete: %d noisy sources, %d suspected port scans",
        len(noisy_sources),
        len(suspected_port_scans),
    )

    return {
        "noisy_sources": noisy_sources,
        "suspected_port_scans": suspected_port_scans,
    }
