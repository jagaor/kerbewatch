import os
from typing import Any

import yaml


# Campos obligatorios que debe contener un fichero de regla Sigma para ser válido
REQUIRED_FIELDS = ("id", "title", "detection")

# Campos opcionales que se propagan a la alerta si están presentes en la regla
OPTIONAL_FIELDS = (
    "description",
    "mitre_technique",
    "mitre_subtechnique",
    "severity",
)


def _extract_rule(raw: dict, source: str) -> dict:
    """Extrae y valida los campos relevantes de una regla cargada desde YAML."""
    rule: dict[str, Any] = {}
    for field in REQUIRED_FIELDS:
        if field not in raw:
            raise ValueError(f"Regla '{source}' sin campo obligatorio '{field}'")
        rule[field] = raw[field]

    for field in OPTIONAL_FIELDS:
        rule[field] = raw.get(field, "")

    detection = raw["detection"]
    if not isinstance(detection, dict) or "selection" not in detection:
        raise ValueError(f"Regla '{source}' sin bloque 'selection' en detection")
    rule["detection"] = detection
    return rule


def load_rules(rules_dir: str) -> list[dict]:
    """Carga todas las reglas Sigma (.yml) de un directorio y retorna lista de dicts."""
    if not os.path.isdir(rules_dir):
        raise FileNotFoundError(f"Directorio de reglas no encontrado: {rules_dir}")

    rules: list[dict] = []
    for filename in sorted(os.listdir(rules_dir)):
        if not filename.endswith((".yml", ".yaml")):
            continue
        path = os.path.join(rules_dir, filename)
        with open(path, "r", encoding="utf-8") as handle:
            raw = yaml.safe_load(handle)
        if not isinstance(raw, dict):
            raise ValueError(f"Fichero de regla inválido (no es un mapa YAML): {path}")
        rules.append(_extract_rule(raw, filename))
    return rules


def _match_field(event: dict, key: str, expected: Any) -> bool:
    """Evalúa un único par campo-valor de una selección Sigma."""
    # Soporte de modificador '|contains' en la clave: 'campo|contains'
    modifier = None
    field_name = key
    if "|" in key:
        field_name, modifier = key.split("|", 1)

    actual = event.get(field_name)
    if actual is None:
        return False

    # Lista de valores esperados => OR implícito
    candidates = expected if isinstance(expected, list) else [expected]

    for candidate in candidates:
        if modifier == "contains":
            if str(candidate).lower() in str(actual).lower():
                return True
        else:
            # Comparación tolerante a tipos (int vs str) y sin distinguir mayúsculas
            if str(actual).lower() == str(candidate).lower():
                return True
    return False


def match_event(event: dict, rule: dict) -> bool:
    """Evalúa un evento normalizado contra la selección de una regla Sigma.

    Implementa un evaluador simplificado: 'condition: selection' se interpreta
    como un AND de todos los pares campo-valor del bloque 'selection'.
    """
    detection = rule.get("detection", {})
    selection = detection.get("selection")
    if not isinstance(selection, dict) or not selection:
        return False

    for key, expected in selection.items():
        if not _match_field(event, key, expected):
            return False
    return True


def evaluate(events: list[dict], rules: list[dict]) -> list[dict]:
    """Evalúa todos los eventos contra todas las reglas y retorna las coincidencias."""
    matches: list[dict] = []
    for event in events:
        for rule in rules:
            if match_event(event, rule):
                matches.append(
                    {
                        "event": event,
                        "rule_id": rule.get("id", ""),
                        "rule_title": rule.get("title", ""),
                        "mitre_technique": rule.get("mitre_technique", ""),
                        "mitre_subtechnique": rule.get("mitre_subtechnique", ""),
                        "severity": rule.get("severity", ""),
                    }
                )
    return matches


def validate_rule_file(path: str) -> tuple[bool, str]:
    """Valida que un fichero YAML de regla tenga los campos obligatorios."""
    if not os.path.isfile(path):
        return False, f"Fichero no encontrado: {path}"
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = yaml.safe_load(handle)
    except yaml.YAMLError as exc:
        return False, f"YAML inválido: {exc}"

    if not isinstance(raw, dict):
        return False, "El contenido no es un mapa YAML"

    for field in REQUIRED_FIELDS:
        if field not in raw:
            return False, f"Falta campo obligatorio: {field}"

    detection = raw["detection"]
    if not isinstance(detection, dict) or "selection" not in detection:
        return False, "El bloque detection no contiene 'selection'"

    return True, "OK"
