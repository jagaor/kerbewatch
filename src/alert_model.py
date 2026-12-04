import hashlib
import uuid
from dataclasses import dataclass, asdict


@dataclass
class Alert:
    """Modelo de alerta enriquecida generada a partir de una coincidencia Sigma."""
    alert_id: str
    timestamp: str
    event_id: int
    account_name: str
    service_name: str
    ticket_encryption_type: str
    client_address: str
    rule_title: str
    mitre_technique: str
    mitre_subtechnique: str
    severity: str
    recommendation: str
    event_hash: str


def _compute_event_hash(timestamp: str, account_name: str, event_id: int) -> str:
    """Calcula SHA-256 de la concatenación timestamp+account_name+event_id."""
    raw = f"{timestamp}{account_name}{event_id}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _recommendation_for(technique: str, subtechnique: str) -> str:
    """Devuelve la recomendación de remediación según la técnica MITRE."""
    if technique == "T1558" and subtechnique == "T1558.003":
        return (
            "Revisar los SPNs asociados a la cuenta afectada y forzar el uso de "
            "cifrado AES (eliminar RC4) en las cuentas de servicio. Auditar las "
            "solicitudes de TGS con etype 0x17 (RC4)."
        )
    if technique == "T1558" and subtechnique == "T1558.004":
        return (
            "Habilitar la pre-autenticación Kerberos en todas las cuentas de usuario "
            "que la tengan deshabilitada. Revisar cuentas con 'Do not require "
            "Kerberos preauthentication' y aplicar la política de seguridad."
        )
    return (
        "Revisar el evento y correlacionar con otras alertas. Aplicar el principio "
        "de mínimo privilegio y auditar las cuentas implicadas."
    )


def build_alert(match: dict) -> Alert:
    """Construye una Alert a partir de un dict de coincidencia de sigma_engine."""
    timestamp = match.get("timestamp", "")
    account_name = match.get("account_name", "")
    event_id = int(match.get("event_id", 0))
    technique = match.get("mitre_technique", "")
    subtechnique = match.get("mitre_subtechnique", "")

    return Alert(
        alert_id=str(uuid.uuid4()),
        timestamp=timestamp,
        event_id=event_id,
        account_name=account_name,
        service_name=match.get("service_name", ""),
        ticket_encryption_type=match.get("ticket_encryption_type", ""),
        client_address=match.get("client_address", ""),
        rule_title=match.get("rule_title", ""),
        mitre_technique=technique,
        mitre_subtechnique=subtechnique,
        severity=match.get("severity", "medium"),
        recommendation=_recommendation_for(technique, subtechnique),
        event_hash=_compute_event_hash(timestamp, account_name, event_id),
    )


def build_alerts(matches: list[dict]) -> list[Alert]:
    """Aplica build_alert a cada coincidencia y devuelve la lista de alertas."""
    return [build_alert(m) for m in matches]


def alert_to_dict(alert: Alert) -> dict:
    """Serializa la dataclass Alert a un diccionario plano para JSON."""
    return asdict(alert)
