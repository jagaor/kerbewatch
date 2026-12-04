import json
import os
import xml.etree.ElementTree as ET
from typing import Optional

from Evtx.Evtx import Evtx


# Namespace XML habitual en los eventos de Windows
_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

# EventIDs relevantes para Kerberoasting / AS-REP Roasting
_EVENT_IDS = {4768, 4769}


def _parse_evtx_record(record) -> Optional[dict]:
    """Extrae los campos de interés de un registro EVTX individual.

    Devuelve None si el registro no corresponde a un EventID 4768 o 4769
    o si no se puede parsear correctamente.
    """
    try:
        xml_str = record.xml()
        root = ET.fromstring(xml_str)
    except Exception:
        return None

    system = root.find("e:System", _NS)
    if system is None:
        return None

    event_id_elem = system.find("e:EventID", _NS)
    if event_id_elem is None or event_id_elem.text is None:
        return None

    try:
        event_id = int(event_id_elem.text)
    except ValueError:
        return None

    if event_id not in _EVENT_IDS:
        return None

    time_created_elem = system.find("e:TimeCreated", _NS)
    timestamp = time_created_elem.get("SystemTime") if time_created_elem is not None else None

    # Extraer todos los campos de EventData en un diccionario
    event_data: dict = {}
    event_data_elem = root.find("e:EventData", _NS)
    if event_data_elem is not None:
        for data in event_data_elem.findall("e:Data", _NS):
            name = data.get("Name")
            if name:
                event_data[name] = data.text

    return {
        "EventID": event_id,
        "TimeCreated": timestamp,
        "TargetUserName": event_data.get("TargetUserName"),
        "ServiceName": event_data.get("ServiceName"),
        "TicketEncryptionType": event_data.get("TicketEncryptionType"),
        "TicketOptions": event_data.get("TicketOptions"),
        "Status": event_data.get("Status"),
        "PreAuthType": event_data.get("PreAuthType"),
        "IpAddress": event_data.get("IpAddress"),
    }


def load_events(path: str) -> list[dict]:
    """Carga eventos desde un fichero .evtx o .json y filtra por EventID 4768/4769.

    Args:
        path: Ruta al fichero de eventos.

    Returns:
        Lista de diccionarios con los eventos filtrados.

    Raises:
        FileNotFoundError: Si la ruta no existe.
        ValueError: Si el formato no es soportado.
    """
    if not os.path.isfile(path):
        raise FileNotFoundError(f"No se encontró el fichero: {path}")

    ext = os.path.splitext(path)[1].lower()
    events: list[dict] = []

    if ext == ".evtx":
        with Evtx(path) as evtx:
            for record in evtx.records():
                parsed = _parse_evtx_record(record)
                if parsed is not None:
                    events.append(parsed)
    elif ext == ".json":
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if not isinstance(raw, list):
            raise ValueError("El JSON debe contener una lista de eventos")
        for item in raw:
            if isinstance(item, dict) and item.get("EventID") in _EVENT_IDS:
                events.append(item)
    else:
        raise ValueError(f"Formato no soportado: {ext}. Use .evtx o .json")

    return events
