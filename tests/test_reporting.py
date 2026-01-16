from datetime import datetime
from pathlib import Path

import pytest

from reporting import IncidentReport, EvidenceItem


def test_incident_report_to_dict() -> None:
    report = IncidentReport(
        title="Test Incident",
        summary="Summary",
        impact="Impact",
        recommendations="Recommendations",
        detected_at=datetime.utcnow(),
        reported_at=datetime.utcnow(),
        severity="Low",
        status="Open",
        analyst="Analyst",
        evidence=[EvidenceItem(description="Log file", reference="/path/to/log")],
        metadata={"case_id": "TEST-1"},
    )

    data = report.to_dict()
    assert data["title"] == "Test Incident"
    assert data["evidence"][0]["description"] == "Log file"
    assert data["metadata"]["case_id"] == "TEST-1"


def test_render_incident_report_to_pdf(tmp_path: Path) -> None:
    # Importar aquí para poder capturar errores específicos de entorno
    try:
        from reporting.pdf_generator import render_incident_report_to_pdf
        # Además comprobamos si weasyprint puede cargar dependencias nativas
        from weasyprint import HTML  # noqa: F401
    except (ImportError, OSError):
        pytest.skip("WeasyPrint not fully available on this platform; skipping PDF test")
    report = IncidentReport(
        title="Test Incident",
        summary="Summary",
        impact="Impact",
        recommendations="Recommendations",
        detected_at=datetime.utcnow(),
        reported_at=datetime.utcnow(),
        severity="Low",
        status="Open",
        analyst="Analyst",
    )

    output = tmp_path / "report.pdf"
    pdf_path = render_incident_report_to_pdf(report, str(output))
    assert Path(pdf_path).is_file()
    # tamaño mayor que 0 bytes
    assert Path(pdf_path).stat().st_size > 0
