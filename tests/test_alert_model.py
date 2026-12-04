import json

import pytest

from src.alert_model import (
    Alert,
    alert_to_dict,
    build_alert,
    compute_event_hash,
)


# Evento normalizado de ejemplo reutilizable en varios tests.
def _evento_base():
    return {
        "timestamp": "2024-03-15T10:22:31Z",
        "event_id": 4769,
        "account_name": "svc_sql",
        "service_name": "MSSQLSvc/db01.corp.local:1433",
        "ticket_encryption_type": "0x17",
        "pre_auth_type": None,
        "client_address": "10.0.5.42",
        "domain": "CORP",
    }


def _match_base(subtechnique: str, rule_name: str):
    return {
        "rule_name": rule_name,
        "rule_id": "kw-0001",
        "mitre_technique": "T1558",
        "mitre_subtechnique": subtechnique,
        "matched_fields": ["ticket_encryption_type"],
        "event": _evento_base(),
    }


def test_build_alert_kerberoasting():
    match = _match_base("T1558.003", "Kerberoasting RC4")
    alert = build_alert(match)

    assert isinstance(alert, Alert)
    assert alert.severity == "high"
    assert "AES" in alert.recommendation
    assert len(alert.event_hash) == 64
    assert all(c in "0123456789abcdef" for c in alert.event_hash)


def test_build_alert_asrep():
    match = _match_base("T1558.004", "AS-REP Roasting")
    alert = build_alert(match)

    assert alert.severity in {"high", "critical"}
    assert "pre-autenticaci\u00f3n" in alert.recommendation.lower()


def test_alert_id_is_unique():
    match = _match_base("T1558.003", "Kerberoasting RC4")
    alertas = [build_alert(match) for _ in range(10)]

    ids = {a.alert_id for a in alertas}
    assert len(ids) == 10


def test_alert_to_dict_serializable():
    match = _match_base("T1558.003", "Kerberoasting RC4")
    alert = build_alert(match)
    data = alert_to_dict(alert)

    assert isinstance(data, dict)
    serializado = json.dumps(data)
    assert isinstance(serializado, str)
    assert "event_hash" in data


def test_event_hash_es_deterministico():
    evento = _evento_base()
    assert compute_event_hash(evento) == compute_event_hash(evento)
