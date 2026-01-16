from typing import Any, Dict, Set

import pytest
from pydantic import ValidationError

from event_analysis.auth_anomaly_enrichment.models import AuthEventNormalized
from event_analysis.auth_anomaly_enrichment.detections import (
    auth_success_privileged_from_unusual_asn,
    mfa_missing_when_expected,
    run_auth_anomaly_enrichment_pipeline,
)


def _base_event(**overrides: object) -> AuthEventNormalized:
    """Crea un evento base válido para reutilizar en tests.

    Esto ayuda a centrar los tests en variaciones de campos concretos
    (resultado de autenticación, tipo de cuenta, ASN, etc.).
    """

    data = {
        "event_id": "evt-1",
        "timestamp": "2024-01-01T10:00:10Z",
        "source_system": "idp",
        "user_id": "admin@example.com",
        "auth_result": "success",
        "src_ip": "203.0.113.10",
        "account_type": "privileged_user",
    }
    data.update(overrides)
    return AuthEventNormalized(**data)  # type: ignore[arg-type]


def test_auth_event_normalized_rejects_invalid_auth_result() -> None:
    with pytest.raises(ValueError):
        _base_event(auth_result="invalid")


def test_auth_event_normalized_enforces_src_port_range() -> None:
    with pytest.raises(ValueError):
        _base_event(src_port=0)
    with pytest.raises(ValueError):
        _base_event(src_port=70000)


def test_auth_event_normalized_forbids_extra_fields() -> None:
    # Campo no definido en el schema debería ser rechazado.
    with pytest.raises(ValidationError):
        AuthEventNormalized(  # type: ignore[call-arg]
            event_id="evt-2",
            timestamp="2024-01-01T10:00:10Z",
            source_system="idp",
            user_id="user@example.com",
            auth_result="success",
            src_ip="203.0.113.11",
            unexpected_field="value",
        )


def test_detection_not_triggered_for_non_success() -> None:
    event = _base_event(auth_result="failure")
    history: Dict[str, Set[str]] = {"admin@example.com": {"AS1234", "AS5678", "AS9999"}}

    result = auth_success_privileged_from_unusual_asn(event, history)
    assert result["triggered"] is False
    assert result["risk_tags"] == []


def test_detection_not_triggered_for_non_privileged_account() -> None:
    event = _base_event(account_type="standard_user")
    history: Dict[str, Set[str]] = {"admin@example.com": {"AS1234", "AS5678", "AS9999"}}

    result = auth_success_privileged_from_unusual_asn(event, history)
    assert result["triggered"] is False
    assert result["risk_tags"] == []


def test_detection_not_triggered_when_no_asn_available() -> None:
    # current_asn no está presente en el evento
    event = _base_event()
    history: Dict[str, Set[str]] = {"admin@example.com": {"AS1234", "AS5678", "AS9999"}}

    result = auth_success_privileged_from_unusual_asn(event, history)
    assert result["triggered"] is False
    assert result["risk_tags"] == []


def test_detection_not_triggered_with_insufficient_history() -> None:
    # Historial demasiado pequeño para considerar el ASN como verdaderamente inusual
    event = _base_event(current_asn="AS4242")
    history: Dict[str, Set[str]] = {"admin@example.com": {"AS1234"}}

    result = auth_success_privileged_from_unusual_asn(event, history, min_history_size=3)
    assert result["triggered"] is False
    assert result["risk_tags"] == []


def test_mfa_missing_when_expected_for_privileged_user() -> None:
    event = _base_event(mfa_used=False)
    mfa_expectation: Dict[str, bool] = {}

    result = mfa_missing_when_expected(event, mfa_expectation=mfa_expectation)
    assert result["triggered"] is True
    assert "mfa_missing_when_expected" in result["risk_tags"]
    assert "mfa_gap_privileged" in result["risk_tags"]


def test_mfa_not_missing_when_used() -> None:
    event = _base_event(mfa_used=True)
    mfa_expectation: Dict[str, bool] = {"admin@example.com": True}

    result = mfa_missing_when_expected(event, mfa_expectation=mfa_expectation)
    assert result["triggered"] is False
    assert result["risk_tags"] == []


def test_mfa_not_expected_for_standard_user() -> None:
    event = _base_event(account_type="standard_user", mfa_used=False)
    mfa_expectation: Dict[str, bool] = {"some_other_user@example.com": True}

    result = mfa_missing_when_expected(event, mfa_expectation=mfa_expectation)
    assert result["triggered"] is False
    assert result["risk_tags"] == []


def test_pipeline_handles_validation_error_and_detections() -> None:
    raw_events: list[Dict[str, Any]] = [
        # Evento válido que debería disparar detección ASN y posiblemente MFA
        {
            "event_id": "evt-1",
            "timestamp": "2024-01-01T10:00:10Z",
            "source_system": "idp",
            "user_id": "admin@example.com",
            "auth_result": "success",
            "src_ip": "203.0.113.10",
            "account_type": "privileged_user",
            "current_asn": "AS4242",
            "mfa_used": False,
        },
        # Evento inválido (falta src_ip) que debe quedar rechazado
        {
            "event_id": "evt-2",
            "timestamp": "2024-01-01T10:00:10Z",
            "source_system": "idp",
            "user_id": "user@example.com",
            "auth_result": "success",
        },
    ]

    user_asn_history: Dict[str, Set[str]] = {
        "admin@example.com": {"AS1234", "AS5678", "AS9999"},
    }

    mfa_expectation: Dict[str, bool] = {
        "admin@example.com": True,
    }

    results = run_auth_anomaly_enrichment_pipeline(
        raw_events,
        user_asn_history=user_asn_history,
        mfa_expectation=mfa_expectation,
        min_asn_history_size=3,
    )

    assert len(results) == 2

    accepted = [r for r in results if r["accepted"]]
    rejected = [r for r in results if not r["accepted"]]

    assert len(accepted) == 1
    assert len(rejected) == 1

    accepted_event = accepted[0]
    assert "auth_success_privileged_from_unusual_asn" in accepted_event["detections"]
    assert "mfa_missing_when_expected" in accepted_event["detections"]
    assert "validation_error" not in accepted_event or accepted_event["validation_error"] is None

    rejected_event = rejected[0]
    assert rejected_event["accepted"] is False
    assert isinstance(rejected_event["validation_error"], str)


def test_detection_triggered_for_unusual_asn_with_sufficient_history() -> None:
    event = _base_event(current_asn="AS4242")
    history: Dict[str, Set[str]] = {"admin@example.com": {"AS1234", "AS5678", "AS9999"}}

    result = auth_success_privileged_from_unusual_asn(event, history, min_history_size=3)
    assert result["triggered"] is True
    assert "origen_anomalo_privileged" in result["risk_tags"]
    assert "asn_no_habitual" in result["risk_tags"]
    assert isinstance(result.get("reason"), str)


def test_detection_not_triggered_when_asn_is_known() -> None:
    event = _base_event(current_asn="AS1234")
    history: Dict[str, Set[str]] = {"admin@example.com": {"AS1234", "AS5678", "AS9999"}}

    result = auth_success_privileged_from_unusual_asn(event, history, min_history_size=3)
    assert result["triggered"] is False
    assert result["risk_tags"] == []
