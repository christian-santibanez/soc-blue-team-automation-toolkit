# Playbook: Enriquecimiento de Eventos de Autenticación Sospechosa

Este playbook implementa un flujo de **enriquecimiento y detección** para eventos de autenticación sospechosa, orientado a equipos SOC / Blue Team.

No aplica acciones de respuesta automática (no bloquea cuentas, no cambia políticas).  
Su propósito es **apoyar al analista** en el triage y priorización.

---

## Documentación asociada

Este directorio se rige por:

- [threat_model.md](cci:7://file:///c:/Users/chris/Desktop/soc-blue-team-automation-toolkit/event_analysis/auth_anomaly_enrichment/threat_model.md:0:0-0:0)  
  Modelo de amenazas del playbook:
  - Activos protegidos.
  - Técnicas MITRE ATT&CK relevantes.
  - Superficies de ataque y límites de confianza.
  - Riesgos de automatización mal diseñada.

- [analysis_flow.md](cci:7://file:///c:/Users/chris/Desktop/soc-blue-team-automation-toolkit/event_analysis/auth_anomaly_enrichment/analysis_flow.md:0:0-0:0)  
  Descripción del flujo de análisis:
  - Input → validación → enriquecimiento → clasificación → salida.
  - Decisiones que **toma** el sistema.
  - Decisiones que **no** toma (responsabilidad humana).
  - Detecciones actuales documentadas.

- [event_schema.md](cci:7://file:///c:/Users/chris/Desktop/soc-blue-team-automation-toolkit/event_analysis/auth_anomaly_enrichment/event_schema.md:0:0-0:0)  
  Schema conceptual del **evento de autenticación normalizado**:
  - Campos obligatorios y opcionales.
  - Límites de tamaño.
  - Campos explícitamente prohibidos (secretos, PII innecesaria, payloads crudos).

---

## Componentes principales

### Modelos ([models.py](cci:7://file:///c:/Users/chris/Desktop/soc-blue-team-automation-toolkit/event_analysis/auth_anomaly_enrichment/models.py:0:0-0:0))

- [AuthEventLocation](cci:2://file:///c:/Users/chris/Desktop/soc-blue-team-automation-toolkit/event_analysis/auth_anomaly_enrichment/models.py:9:0-23:5)
  - `country_code` (ISO 3166-1 alpha-2, opcional).
  - `region` (cadena corta, opcional).
  - Sin direcciones físicas ni coordenadas precisas.

- [AuthEventNormalized](cci:2://file:///c:/Users/chris/Desktop/soc-blue-team-automation-toolkit/event_analysis/auth_anomaly_enrichment/models.py:26:0-84:79) (Pydantic)
  - Aplica:
    - Tipado estricto.
    - Límites de longitud razonables.
    - Validación de `auth_result` (`success`/`failure`).
    - Rango válido para `src_port`.
    - Límite de número y tamaño de `risk_tags`.
    - `extra = "forbid"` (deny-by-default: campos inesperados se rechazan).
  - Incluye, entre otros:
    - `event_id`, `timestamp`, `source_system`, `user_id`, `auth_result`, `src_ip`.
    - Opcionales: `src_port`, `src_hostname`, `location`, `auth_method`, `mfa_used`,
      `device_id`, `client_app`, `account_type`, `risk_tags`,
      `enrichment_status`, `validation_status`, `correlation_id`, `current_asn`.

### Detecciones ([detections.py](cci:7://file:///c:/Users/chris/Desktop/soc-blue-team-automation-toolkit/event_analysis/auth_anomaly_enrichment/detections.py:0:0-0:0))

- [auth_success_privileged_from_unusual_asn(...)](cci:1://file:///c:/Users/chris/Desktop/soc-blue-team-automation-toolkit/event_analysis/auth_anomaly_enrichment/detections.py:11:0-87:5)
  - Detecta autenticaciones **exitosas** de cuentas `privileged_user` desde un ASN no habitual.
  - Usa historial de ASN por usuario (`user_asn_history`) y un tamaño mínimo de historial (`min_history_size`) para reducir falsos positivos.
  - Etiquetas de riesgo:
    - `origen_anomalo_privileged`
    - `asn_no_habitual`

- [mfa_missing_when_expected(...)](cci:1://file:///c:/Users/chris/Desktop/soc-blue-team-automation-toolkit/event_analysis/auth_anomaly_enrichment/detections.py:90:0-133:5)
  - Detecta casos donde se esperaba MFA y no se usó.
  - La expectativa de MFA se define por:
    - Mapa `mfa_expectation[user_id] == True`, y/o
    - Política por defecto para cuentas privilegiadas.
  - Etiquetas de riesgo:
    - [mfa_missing_when_expected](cci:1://file:///c:/Users/chris/Desktop/soc-blue-team-automation-toolkit/event_analysis/auth_anomaly_enrichment/detections.py:90:0-133:5)
    - `mfa_gap_privileged` (si la cuenta es privilegiada).

---

## Pipeline de enriquecimiento ([run_auth_anomaly_enrichment_pipeline](cci:1://file:///c:/Users/chris/Desktop/soc-blue-team-automation-toolkit/event_analysis/auth_anomaly_enrichment/detections.py:136:0-212:18))

Función:

```python
from event_analysis.auth_anomaly_enrichment.detections import (
    run_auth_anomaly_enrichment_pipeline,
)

results = run_auth_anomaly_enrichment_pipeline(
    raw_events,
    user_asn_history=user_asn_history,
    mfa_expectation=mfa_expectation,
    min_asn_history_size=3,
)