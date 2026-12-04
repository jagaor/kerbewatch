import json
import os

import pytest

from src.evtx_parser import load_events
from src.event_normalizer import normalize_batch
from src.sigma_engine import load_rules, evaluate
from src.alert_model import build_alerts


RULES_DIR = os.path.join(os.path.dirname(__file__), "..", "rules")
MOCK_EVENTS = os.path.join(os.path.dirname(__file__), "..", "mock_data", "sample_events.json")


def test_full_pipeline_detects_5_alerts():
    # 1. Carga de eventos desde el fichero de ejemplo
    raw_events = load_events(MOCK_EVENTS)
    assert len(raw_events) > 0

    # 2. Normalización al esquema interno
    normalized = normalize_batch(raw_events)
    assert len(normalized) == len(raw_events)

    # 3. Carga de reglas Sigma desde el directorio rules/
    rules = load_rules(RULES_DIR)
    assert len(rules) > 0

    # 4. Evaluación de eventos contra reglas
    matches = evaluate(normalized, rules)

    # 5. Construcción de alertas enriquecidas
    alerts = build_alerts(matches)

    # 6. Verificación del número total de alertas
    assert len(alerts) == 5

    # 7. Distribución por sub-técnica MITRE
    t1558_003 = [a for a in alerts if a.mitre_subtechnique == "T1558.003"]
    t1558_004 = [a for a in alerts if a.mitre_subtechnique == "T1558.004"]
    assert len(t1558_003) == 3
    assert len(t1558_004) == 2


def test_full_pipeline_no_false_positives(tmp_path):
    # Eventos sintéticos benignos: solo 4769 con cifrado AES (0x12)
    benign_events = [
        {
            "EventID": 4769,
            "TimeCreated": "2024-01-15T10:00:00Z",
            "TargetUserName": "svc_legit@CORP.LOCAL",
            "ServiceName": "HTTP/srv01.corp.local",
            "TicketEncryptionType": "0x12",
            "IpAddress": "10.0.0.50",
        }
    ]
    events_file = tmp_path / "benign_events.json"
    events_file.write_text(json.dumps(benign_events), encoding="utf-8")

    raw = load_events(str(events_file))
    normalized = normalize_batch(raw)
    rules = load_rules(RULES_DIR)
    matches = evaluate(normalized, rules)

    assert matches == []
