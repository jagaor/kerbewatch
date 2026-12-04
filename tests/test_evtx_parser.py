import json
from pathlib import Path

import pytest

from src.evtx_parser import load_events


SAMPLE_EVENTS = Path(__file__).resolve().parent.parent / "mock_data" / "sample_events.json"


def test_load_events_json_returns_only_4768_4769():
    """Solo deben sobrevivir los EventID 4768 y 4769; el 4624 se descarta."""
    eventos = load_events(SAMPLE_EVENTS)

    assert eventos, "El parser no devolvio ningun evento del fichero de ejemplo"
    for evento in eventos:
        assert evento["event_id"] in (4768, 4769), (
            f"EventID inesperado tras el filtrado: {evento['event_id']}"
        )


def test_load_events_file_not_found(tmp_path):
    """Una ruta inexistente debe provocar FileNotFoundError."""
    ruta_falsa = tmp_path / "no_existe.evtx"

    with pytest.raises(FileNotFoundError):
        load_events(ruta_falsa)


def test_load_events_unsupported_format(tmp_path):
    """Una extension no soportada debe lanzar ValueError."""
    fichero_txt = tmp_path / "eventos.txt"
    fichero_txt.write_text("esto no es un evtx ni un json de eventos", encoding="utf-8")

    with pytest.raises(ValueError):
        load_events(fichero_txt)


def test_load_events_count():
    """El sample contiene 48 eventos y uno es 4624, por lo que quedan 47."""
    eventos = load_events(SAMPLE_EVENTS)

    assert len(eventos) == 47


def test_load_events_json_estructura_minima():
    """Cada evento filtrado conserva los campos crudos necesarios para normalizar."""
    eventos = load_events(SAMPLE_EVENTS)

    for evento in eventos:
        assert isinstance(evento, dict)
        assert "event_id" in evento
        assert "timestamp" in evento
