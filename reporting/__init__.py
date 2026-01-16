"""Módulo de generación de reportes de incidentes.
Separa los datos (modelo de incidente) de la presentación (HTML/PDF).
"""

from .incident_report import IncidentReport, EvidenceItem

__all__ = [
    "IncidentReport",
    "EvidenceItem",
]
