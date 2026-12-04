import json
from pathlib import Path
from collections import Counter

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

from alert_model import Alert


# Colores asociados a cada nivel de severidad para la columna Severidad
_COLOR_SEVERIDAD = {
    "HIGH": "bold red",
    "MEDIUM": "bold yellow",
    "LOW": "bold cyan",
}


def print_table(alerts: list[Alert], console: Console) -> None:
    """Imprime una tabla Rich con el detalle de cada alerta generada."""
    if not alerts:
        print_no_alerts(console)
        return

    table = Table(title="KerbeWatch - Alertas detectadas", show_lines=False)
    table.add_column("Timestamp", style="white", no_wrap=True)
    table.add_column("EventID", justify="center")
    table.add_column("Tecnica", style="magenta")
    table.add_column("SubTecnica", style="magenta")
    table.add_column("Usuario", style="green")
    table.add_column("Servicio", style="cyan")
    table.add_column("IP Cliente", style="white")
    table.add_column("Severidad", justify="center")

    for alert in alerts:
        color = _COLOR_SEVERIDAD.get(alert.severity.upper(), "white")
        severidad = Text(alert.severity.upper(), style=color)
        table.add_row(
            alert.timestamp,
            str(alert.event_id),
            alert.mitre_technique,
            alert.mitre_subtechnique or "-",
            alert.account_name,
            alert.service_name or "-",
            alert.client_address or "-",
            severidad,
        )

    console.print(table)


def print_summary(alerts: list[Alert], console: Console) -> None:
    """Imprime un panel resumen con el conteo de alertas por tecnica MITRE."""
    if not alerts:
        print_no_alerts(console)
        return

    conteo = Counter(alert.mitre_technique for alert in alerts)
    lineas = [f"Total de alertas: {len(alerts)}"]
    for tecnica, total in sorted(conteo.items()):
        lineas.append(f"  {tecnica}: {total}")

    console.print(Panel("\n".join(lineas), title="Resumen por tecnica MITRE", border_style="blue"))


def save_json(alerts: list[Alert], output_path: str) -> Path:
    """Serializa las alertas a JSON estructurado creando el directorio si no existe."""
    destino = Path(output_path)
    destino.parent.mkdir(parents=True, exist_ok=True)

    datos = [alert.alert_to_dict() for alert in alerts]
    with destino.open("w", encoding="utf-8") as fh:
        json.dump(datos, fh, indent=2, ensure_ascii=False)

    return destino


def print_no_alerts(console: Console) -> None:
    """Muestra un mensaje indicando que no se detectaron amenazas."""
    console.print("[bold green]No se detectaron amenazas Kerberos en los eventos analizados.[/bold green]")
