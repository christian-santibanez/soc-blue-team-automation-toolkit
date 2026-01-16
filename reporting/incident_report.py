from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Dict, Any


@dataclass
class EvidenceItem:
    """Representa un elemento de evidencia incluido en el reporte."""

    description: str
    reference: str  # ruta de archivo, ID de caso, etc.


@dataclass
class IncidentReport:
    """Modelo simple de reporte de incidente SOC."""

    title: str
    summary: str
    impact: str
    recommendations: str
    detected_at: datetime
    reported_at: datetime
    severity: str
    status: str
    analyst: str

    evidence: List[EvidenceItem] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "title": self.title,
            "summary": self.summary,
            "impact": self.impact,
            "recommendations": self.recommendations,
            "detected_at": self.detected_at.isoformat(),
            "reported_at": self.reported_at.isoformat(),
            "severity": self.severity,
            "status": self.status,
            "analyst": self.analyst,
            "evidence": [e.__dict__ for e in self.evidence],
            "metadata": self.metadata,
        }
