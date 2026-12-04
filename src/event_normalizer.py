"""Módulo de normalización de eventos Kerberos.

Transforma eventos crudos (provenientes de python-evtx o de JSON exportado)
al esquema interno de KerbeWatch, validándolos con jsonschema.
"""

from __future__ import annotations

import logging
from typing import Any

import jsonschema

logger = logging.getLogger(__name__)

# Esquema interno de un evento normalizado (JSON Schema Draft-7)
SCHEMA: dict[str, Any] = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "KerbeWatchNormalizedEvent",
    "type": "object",
    "required": [
        "timestamp",
        "event_id",
        "account_name",
        "service_name",
        "ticket_encryption_type",
        "pre_auth_type",
        "client_address",
        "domain",
    ],
    "properties": {
        "timestamp": {"type": "string", "minLength": 1},
        "event_id": {"type": "integer", "enum": [4768, 4769]},
        "account_name": {"type": "string"},
        "service_name": {"type": "string"},
        "ticket_encryption_type": {"type": "string"},
        "pre_auth_type": {"type": "string"},
        "client_address": {"type": "string"},
        "domain": {"type": "string"},
    },
    "additionalProperties": False,
}

# Alias aceptados para cada campo del esquema interno
_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "timestamp": ("timestamp", "TimeCreated", "time_created", "@timestamp"),
    "event_id": ("event_id", "EventID", "eventId"),
    "account_name": ("account_name", "TargetUserName", "target_user_name"),
    "service_name": ("service_name", "ServiceName", "service"),
    "ticket_encryption_type": (
        "ticket_encryption_type",
        "TicketEncryptionType",
        "ticket_encryption",
    ),
    "pre_auth_type": ("pre_auth_type", "PreAuthType", "preauth_type"),
    "client_address": ("client_address", "IpAddress", "ip_address", "ClientAddress"),
    "domain": ("domain", "TargetDomainName", "domain_name"),
}


def _extract(raw_event: dict[str, Any], field: str) -> Any:
    """Busca el primer alias presente en el evento crudo."""
    for alias in _FIELD_ALIASES[field]:
        if alias in raw_event and raw_event[alias] is not None:
            return raw_event[alias]
    return None


def _to_hex_string(value: Any) -> str:
    """Convierte el tipo de cifrado a representación hexadecimal tipo '0x17'."""
    if value is None:
        return "unknown"
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.lower().startswith("0x"):
            return stripped.lower()
        try:
            return format(int(stripped, 0), "#04x")
        except (ValueError, TypeError):
            return stripped or "unknown"
    if isinstance(value, int):
        return format(value, "#04x")
    return "unknown"


def normalize(raw_event: dict[str, Any]) -> dict[str, Any]:
    """Normaliza un evento crudo al esquema interno y lo valida.

    Lanza jsonschema.ValidationError si el resultado no cumple el SCHEMA.
    """
    if not isinstance(raw_event, dict):
        raise TypeError("raw_event debe ser un diccionario")

    event_id_raw = _extract(raw_event, "event_id")
    try:
        event_id = int(event_id_raw) if event_id_raw is not None else -1
    except (ValueError, TypeError):
        event_id = -1

    pre_auth_raw = _extract(raw_event, "pre_auth_type")
    pre_auth_type = str(pre_auth_raw) if pre_auth_raw is not None else "unknown"

    normalized: dict[str, Any] = {
        "timestamp": str(_extract(raw_event, "timestamp") or "unknown"),
        "event_id": event_id,
        "account_name": str(_extract(raw_event, "account_name") or "unknown"),
        "service_name": str(_extract(raw_event, "service_name") or "unknown"),
        "ticket_encryption_type": _to_hex_string(
            _extract(raw_event, "ticket_encryption_type")
        ),
        "pre_auth_type": pre_auth_type,
        "client_address": str(_extract(raw_event, "client_address") or "unknown"),
        "domain": str(_extract(raw_event, "domain") or "unknown"),
    }

    jsonschema.validate(instance=normalized, schema=SCHEMA)
    return normalized


def normalize_batch(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normaliza una lista de eventos descartando los inválidos."""
    valid: list[dict[str, Any]] = []
    for index, raw in enumerate(events):
        try:
            valid.append(normalize(raw))
        except (jsonschema.ValidationError, TypeError, ValueError) as exc:
            logger.warning("Evento %d descartado por validación: %s", index, exc)
    return valid
