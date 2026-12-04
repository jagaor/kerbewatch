import json
from pathlib import Path

import pytest

from src.sigma_engine import SigmaEngine


# Raíz del proyecto para localizar reglas y datos de ejemplo
PROJECT_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = PROJECT_ROOT / "rules"
SAMPLE_EVENTS = PROJECT_ROOT / "mock_data" / "sample_events.json"


@pytest.fixture
def kerberoasting_rule():
    """Regla Sigma inline para detectar Kerberoasting con RC4 (0x17)."""
    return {
        "title": "Kerberoasting RC4",
        "id": "test-kerb-rc4",
        "status": "experimental",
        "description": "Solicitud TGS con RC4 sobre cuenta de servicio",
        "tags": ["attack.t1558.003"],
        "logsource": {"product": "windows", "service": "security"},
        "detection": {
            "selection": {
                "event_id": 4769,
                "ticket_encryption_type": "0x17",
            },
            "condition": "selection",
        },
        "level": "high",
    }


@pytest.fixture
def asrep_rule():
    """Regla Sigma inline para detectar AS-REP Roasting."""
    return {
        "title": "AS-REP Roasting",
        "id": "test-asrep",
        "status": "experimental",
        "description": "Solicitud TGT sin preautenticación",
        "tags": ["attack.t1558.004"],
        "logsource": {"product": "windows", "service": "security"},
        "detection": {
            "selection": {
                "event_id": 4768,
                "pre_auth_type": "0",
                "status": "0x0",
            },
            "condition": "selection",
        },
        "level": "high",
    }


def test_load_rules_loads_all_yml():
    engine = SigmaEngine()
    rules = engine.load_rules(RULES_DIR)
    assert len(rules) == 3


def test_match_event_kerberoasting_hit(kerberoasting_rule):
    engine = SigmaEngine()
    engine.add_rule(kerberoasting_rule)
    event = {
        "timestamp": "2024-01-01T10:00:00Z",
        "event_id": 4769,
        "account_name": "svc_sql",
        "service_name": "MSSQLSvc/db.corp.local",
        "ticket_encryption_type": "0x17",
        "pre_auth_type": None,
        "client_address": "10.0.0.5",
        "domain": "CORP",
    }
    assert engine.match_event(event) is True


def test_match_event_aes_no_hit(kerberoasting_rule):
    engine = SigmaEngine()
    engine.add_rule(kerberoasting_rule)
    event = {
        "timestamp": "2024-01-01T10:00:00Z",
        "event_id": 4769,
        "account_name": "svc_sql",
        "service_name": "MSSQLSvc/db.corp.local",
        "ticket_encryption_type": "0x12",
        "pre_auth_type": None,
        "client_address": "10.0.0.5",
        "domain": "CORP",
    }
    assert engine.match_event(event) is False


def test_match_event_asrep_hit(asrep_rule):
    engine = SigmaEngine()
    engine.add_rule(asrep_rule)
    event = {
        "timestamp": "2024-01-01T11:00:00Z",
        "event_id": 4768,
        "account_name": "jdoe",
        "service_name": "krbtgt/CORP",
        "ticket_encryption_type": "0x17",
        "pre_auth_type": "0",
        "status": "0x0",
        "client_address": "10.0.0.9",
        "domain": "CORP",
    }
    assert engine.match_event(event) is True


def test_evaluate_returns_correct_count():
    engine = SigmaEngine()
    engine.load_rules(RULES_DIR)
    with SAMPLE_EVENTS.open("r", encoding="utf-8") as fh:
        events = json.load(fh)
    matches = engine.evaluate(events)
    assert len(matches) == 5


def test_validate_rule_file_ok(kerberoasting_rule):
    engine = SigmaEngine()
    assert engine.validate_rule(kerberoasting_rule) is True


def test_validate_rule_file_missing_field():
    engine = SigmaEngine()
    invalid_rule = {"title": "Incompleta", "detection": {"selection": {}}}
    assert engine.validate_rule(invalid_rule) is False
