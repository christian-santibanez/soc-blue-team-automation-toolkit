import json
from pathlib import Path

from event_analysis import parse_log_file, normalize_events, find_basic_anomalies


def test_parse_log_file_json_lines(tmp_path: Path) -> None:
    path = tmp_path / "logs.jsonl"
    data = [
        {"source_ip": "10.0.0.1", "dest_ip": "10.0.0.2", "timestamp": "2024-01-01T00:00:00Z"},
        {"source_ip": "10.0.0.1", "dest_ip": "10.0.0.3", "timestamp": "2024-01-01T00:01:00Z"},
    ]
    with path.open("w", encoding="utf-8") as f:
        for item in data:
            f.write(json.dumps(item) + "\n")

    events = list(parse_log_file(str(path)))
    assert len(events) == 2
    assert events[0]["source_ip"] == "10.0.0.1"


def test_normalize_and_find_basic_anomalies(tmp_path: Path) -> None:
    path = tmp_path / "logs.json"
    data = [
        {"source_ip": "10.0.0.1", "dest_ip": "10.0.0.2", "dest_port": 80},
        {"source_ip": "10.0.0.1", "dest_ip": "10.0.0.3", "dest_port": 81},
        {"source_ip": "10.0.0.1", "dest_ip": "10.0.0.4", "dest_port": 82},
    ]
    path.write_text(json.dumps(data), encoding="utf-8")

    events = list(parse_log_file(str(path)))
    events_norm = normalize_events(events)

    # src_ip y dst_ip deben existir tras la normalización
    assert all("src_ip" in e for e in events_norm)
    assert all("dst_ip" in e for e in events_norm)

    # Umbrales bajos para que se detecte actividad
    results = find_basic_anomalies(events_norm, ip_threshold=1, port_scan_threshold=2)
    assert results["noisy_sources"]
    assert results["suspected_port_scans"]
