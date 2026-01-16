import logging
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set

from pydantic import ValidationError

from .models import AuthEventNormalized


logger = logging.getLogger(__name__)


def auth_success_privileged_from_unusual_asn(
    event: AuthEventNormalized,
    user_asn_history: Mapping[str, Set[str]],
    min_history_size: int = 3,
) -> Dict[str, object]:
    """Detecta autenticación exitosa de cuenta privilegiada desde ASN no habitual.

    Parámetros
    -----------
    event:
        Evento de autenticación ya normalizado y validado.
    user_asn_history:
        Mapa de `user_id` -> conjunto de ASN habituales conocidos para el usuario.
    min_history_size:
        Tamaño mínimo de historial para considerar que el conjunto de ASN es
        representativo. Si el historial es menor, no se dispara la señal, pero
        se puede anotar como "nuevo contexto" aguas arriba.

    Retorna
    -------
    dict con claves:
      - "triggered" (bool): si se cumple la condición principal.
      - "risk_tags" (list[str]): etiquetas sugeridas para el evento.
      - "reason" (str | None): explicación breve apta para logs / analistas.
    """

    # Solo nos interesan autenticaciones exitosas de cuentas privilegiadas.
    if event.auth_result != "success":
        return {"triggered": False, "risk_tags": [], "reason": None}

    if (event.account_type or "").strip() != "privileged_user":
        return {"triggered": False, "risk_tags": [], "reason": None}

    # El ASN actual debe venir de un paso de enriquecimiento previo.
    # No lo incluimos como campo obligatorio en el modelo base para mantener
    # separación clara entre normalización y enriquecimiento.
    current_asn = getattr(event, "current_asn", None)
    if not isinstance(current_asn, str) or not current_asn.strip():
        logger.debug("No ASN available for event_id=%s; skipping ASN-based detection", event.event_id)
        return {"triggered": False, "risk_tags": [], "reason": None}

    user_history: Optional[Set[str]] = user_asn_history.get(event.user_id)

    # Si no hay historial o es muy pequeño, evitamos marcar como anómalo fuerte.
    if not user_history or len(user_history) < min_history_size:
        logger.debug(
            "Insufficient ASN history for user_id=%s (size=%s); not triggering detection",
            event.user_id,
            0 if not user_history else len(user_history),
        )
        return {"triggered": False, "risk_tags": [], "reason": None}

    if current_asn in user_history:
        # ASN ya conocido para este usuario; nada anómalo desde este criterio aislado.
        return {"triggered": False, "risk_tags": [], "reason": None}

    # En este punto, tenemos:
    # - Cuenta privilegiada
    # - Autenticación exitosa
    # - ASN actual no presente en historial suficiente
    risk_tags: List[str] = [
        "origen_anomalo_privileged",
        "asn_no_habitual",
    ]

    reason = (
        "Privileged account successful login from unusual ASN; "
        f"event_id={event.event_id}, user_id={event.user_id}, current_asn={current_asn}"
    )

    logger.info("Detection auth_success_privileged_from_unusual_asn triggered: %s", reason)

    return {
        "triggered": True,
        "risk_tags": risk_tags,
        "reason": reason,
    }


def mfa_missing_when_expected(
    event: AuthEventNormalized,
    mfa_expectation: Mapping[str, bool],
    default_expect_mfa_for_privileged: bool = True,
) -> Dict[str, object]:
    """Detecta casos donde se esperaba MFA pero no se utilizó.

    La expectativa de MFA puede provenir de:
    - Políticas por usuario (mfa_expectation[user_id] == True)
    - Una política por defecto para cuentas privilegiadas.
    """

    if event.auth_result != "success":
        return {"triggered": False, "risk_tags": [], "reason": None}

    # Determinar si se esperaba MFA para este usuario.
    expected = mfa_expectation.get(event.user_id)

    if expected is None and default_expect_mfa_for_privileged:
        expected = (event.account_type or "").strip() == "privileged_user"

    if not expected:
        return {"triggered": False, "risk_tags": [], "reason": None}

    # Si se esperaba MFA, comprobamos si realmente se usó.
    if event.mfa_used is True:
        return {"triggered": False, "risk_tags": [], "reason": None}

    risk_tags: List[str] = ["mfa_missing_when_expected"]
    if (event.account_type or "").strip() == "privileged_user":
        risk_tags.append("mfa_gap_privileged")

    reason = (
        "MFA expected but not used for authentication; "
        f"event_id={event.event_id}, user_id={event.user_id}, account_type={event.account_type}"
    )

    logger.info("Detection mfa_missing_when_expected triggered: %s", reason)

    return {
        "triggered": True,
        "risk_tags": risk_tags,
        "reason": reason,
    }


def run_auth_anomaly_enrichment_pipeline(
    raw_events: Iterable[Dict[str, Any]],
    user_asn_history: Mapping[str, Set[str]],
    mfa_expectation: Mapping[str, bool],
    min_asn_history_size: int = 3,
) -> List[Dict[str, Any]]:
    """Pipeline sencillo: validación Pydantic + detecciones → salida apta para SIEM.

    Espera eventos ya razonablemente normalizados a nivel de nombres de campo,
    alineados con `AuthEventNormalized`. La función aplica:

    - Validación de esquema y tamaños (Pydantic).
    - Detección de ASN inusual para cuentas privilegiadas.
    - Detección de ausencia de MFA donde era esperada.

    Devuelve una lista de diccionarios con campos:
      - "accepted" (bool): si el evento pasó validación.
      - "event" (dict): representación serializada del evento validado (si accepted=True).
      - "risk_tags" (list[str]): conjunto unificado de etiquetas de riesgo.
      - "detections" (list[str]): nombres de detecciones que se activaron.
      - "validation_error" (str | None): descripción del error de validación si rejected.
    """

    results: List[Dict[str, Any]] = []

    for raw in raw_events:
        try:
            event = AuthEventNormalized(**raw)
        except ValidationError as exc:
            logger.warning("Validation error for auth event: %s", exc)
            results.append(
                {
                    "accepted": False,
                    "event": None,
                    "risk_tags": [],
                    "detections": [],
                    "validation_error": str(exc),
                }
            )
            continue

        detections_fired: List[str] = []
        risk_tags: List[str] = []

        # Detección ASN inusual
        asn_result = auth_success_privileged_from_unusual_asn(
            event, user_asn_history=user_asn_history, min_history_size=min_asn_history_size
        )
        if asn_result.get("triggered"):
            detections_fired.append("auth_success_privileged_from_unusual_asn")
            risk_tags.extend(asn_result.get("risk_tags", []))

        # Detección MFA ausente donde era esperada
        mfa_result = mfa_missing_when_expected(event, mfa_expectation=mfa_expectation)
        if mfa_result.get("triggered"):
            detections_fired.append("mfa_missing_when_expected")
            risk_tags.extend(mfa_result.get("risk_tags", []))

        # Eliminar duplicados preservando orden
        seen: Set[str] = set()
        unique_risk_tags: List[str] = []
        for tag in risk_tags:
            if tag not in seen:
                seen.add(tag)
                unique_risk_tags.append(tag)

        results.append(
            {
                "accepted": True,
                "event": event.dict(),
                "risk_tags": unique_risk_tags,
                "detections": detections_fired,
                "validation_error": None,
            }
        )

    return results
