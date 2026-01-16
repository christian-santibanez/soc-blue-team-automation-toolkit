import logging
import os
from pathlib import Path
from typing import Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape
from weasyprint import HTML

from .incident_report import IncidentReport

logger = logging.getLogger(__name__)


def _get_env(templates_dir: Path) -> Environment:
    return Environment(
        loader=FileSystemLoader(str(templates_dir)),
        autoescape=select_autoescape(["html", "xml"]),
    )


def render_incident_report_to_pdf(
    report: IncidentReport,
    output_path: str,
    templates_dir: Optional[str] = None,
    template_name: str = "incident_report.html",
) -> str:
    """Renderiza un IncidentReport a PDF usando una plantilla HTML.

    - `templates_dir` por defecto apunta a `reporting/templates` dentro del paquete.
    - Devuelve la ruta absoluta del PDF generado.
    """
    if templates_dir is None:
        templates_dir = os.path.join(os.path.dirname(__file__), "templates")

    templates_path = Path(templates_dir)
    env = _get_env(templates_path)
    template = env.get_template(template_name)

    context = report.to_dict()
    html_str = template.render(**context)

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    logger.info("Rendering incident report PDF to %s", output)
    HTML(string=html_str).write_pdf(str(output))
    return str(output.resolve())
