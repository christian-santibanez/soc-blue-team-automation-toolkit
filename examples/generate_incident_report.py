"""Ejemplo de generación de reporte de incidente en PDF.

Uso:
    python generate_incident_report.py --output ./reports/incident_example.pdf
"""

import argparse
from datetime import datetime, timedelta
from pathlib import Path

from security_core import configure_logging
from reporting import IncidentReport, EvidenceItem, render_incident_report_to_pdf


def main() -> None:
    parser = argparse.ArgumentParser(description="Genera un reporte de incidente de ejemplo en PDF")
    parser.add_argument("--output", required=True, help="Ruta de salida del PDF a generar")
    args = parser.parse_args()

    logger = configure_logging(__name__)

    report = IncidentReport(
        title="Simulated phishing campaign detected",
        summary=(
            "During routine monitoring, a simulated phishing campaign was detected "
            "targeting multiple corporate users."
        ),
        impact=(
            "Potential credential disclosure and unauthorized access to internal systems "
            "if users had interacted with the phishing emails."
        ),
        recommendations=(
            "1) Enforce MFA on critical applications.\n"
            "2) Run an awareness campaign focusing on phishing.\n"
            "3) Review email gateway rules to improve detection of similar campaigns."
        ),
        detected_at=datetime.utcnow() - timedelta(hours=2),
        reported_at=datetime.utcnow(),
        severity="Medium",
        status="Contained",
        analyst="SOC Analyst",
        evidence=[
            EvidenceItem(
                description="Email gateway logs highlighting blocked phishing messages",
                reference="/evidence/email_gateway_logs_2024-01-01.csv",
            ),
            EvidenceItem(
                description="Export of potentially targeted users",
                reference="/evidence/targeted_users.xlsx",
            ),
        ],
        metadata={
            "case_id": "INC-2024-0001",
            "environment": "Production",
        },
    )

    output_path = Path(args.output)
    pdf_path = render_incident_report_to_pdf(report, str(output_path))
    logger.info("Incident report generated at: %s", pdf_path)


if __name__ == "__main__":  # pragma: no cover
    main()
