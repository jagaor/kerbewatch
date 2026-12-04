#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Punto de entrada CLI de KerbeWatch.

Orquesta el pipeline de detección: parseo, normalización, evaluación Sigma,
construcción de alertas y reporte.
"""

import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.logging import RichHandler
from rich.table import Table
import logging

from evtx_parser import load_events
from event_normalizer import normalize_events
from sigma_engine import SigmaEngine
from alert_model import build_alerts
from reporter import report_alerts

app = typer.Typer(help="KerbeWatch: detección de Kerberoasting y AS-REP Roasting")
console = Console()


def _banner():
    """Muestra el banner de bienvenida."""
    console.print(r"""[bold cyan]
  _  __         _          _       _ _       
 | |/ /___ _ __| |__   ___| |__   | | |_ __ _ 
 | ' // _ \ '__| '_ \ / _ \ '_ \  | | __/ _` |
 | . \  __/ |  | |_) |  __/ |_) | | | || (_| |
 |_|\_\___|_|  |_.__/ \___|_.__/  |_|\__\__,_|
[/bold cyan]""")
    console.print("[bold]KerbeWatch v1.0.0[/bold]\n")


def _setup_logging():
    """Configura logging con RichHandler."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(message)s",
        handlers=[RichHandler(console=console, show_time=False, show_path=False)],
    )


@app.command()
def scan(
    input: Path = typer.Option(..., "--input", "-i", help="Ruta a fichero .evtx o .json de eventos"),
    rules: Path = typer.Option(Path("rules/"), "--rules", "-r", help="Directorio de reglas Sigma"),
    format: str = typer.Option("table", "--format", "-f", help="Formato de salida: table o json"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Ruta de fichero JSON de salida"),
):
    """Ejecuta el pipeline de detección sobre eventos de Windows."""
    _banner()
    _setup_logging()

    if format not in ("table", "json"):
        console.print("[red]Error: --format debe ser 'table' o 'json'[/red]")
        raise typer.Exit(code=1)

    try:
        console.print(f"[cyan]Cargando eventos desde:[/cyan] {input}")
        raw_events = load_events(input)
        console.print(f"[green]Eventos cargados:[/green] {len(raw_events)}")

        console.print("[cyan]Normalizando eventos...[/cyan]")
        normalized = normalize_events(raw_events)
        console.print(f"[green]Eventos normalizados:[/green] {len(normalized)}")

        console.print(f"[cyan]Cargando reglas Sigma desde:[/cyan] {rules}")
        engine = SigmaEngine(rules)
        matches = engine.evaluate(normalized)
        console.print(f"[green]Coincidencias encontradas:[/green] {len(matches)}")

        console.print("[cyan]Construyendo alertas...[/cyan]")
        alerts = build_alerts(matches)

        console.print("[cyan]Generando reporte...[/cyan]")
        report_alerts(alerts, output_format=format, output_path=output)

    except FileNotFoundError as e:
        console.print(f"[red]Error: fichero no encontrado: {e}[/red]")
        raise typer.Exit(code=1)
    except Exception as e:
        console.print(f"[red]Error inesperado: {e}[/red]")
        raise typer.Exit(code=1)


@app.command("validate-rules")
def validate_rules(
    rules: Path = typer.Option(Path("rules/"), "--rules", "-r", help="Directorio de reglas Sigma"),
):
    """Valida la sintaxis de las reglas Sigma en el directorio indicado."""
    _banner()
    _setup_logging()

    if not rules.is_dir():
        console.print(f"[red]Error: el directorio {rules} no existe[/red]")
        raise typer.Exit(code=1)

    try:
        engine = SigmaEngine(rules)
        results = engine.validate_rules()
        table = Table(title="Validación de reglas Sigma")
        table.add_column("Regla", style="cyan")
        table.add_column("Estado", style="green")
        table.add_column("Detalle", style="yellow")
        for name, ok, detail in results:
            table.add_row(name, "OK" if ok else "FALLO", detail)
        console.print(table)
        if not all(ok for _, ok, _ in results):
            raise typer.Exit(code=1)
    except Exception as e:
        console.print(f"[red]Error al validar reglas: {e}[/red]")
        raise typer.Exit(code=1)


@app.command("list-rules")
def list_rules(
    rules: Path = typer.Option(Path("rules/"), "--rules", "-r", help="Directorio de reglas Sigma"),
):
    """Lista las reglas Sigma disponibles con su técnica MITRE y severidad."""
    _banner()
    _setup_logging()

    if not rules.is_dir():
        console.print(f"[red]Error: el directorio {rules} no existe[/red]")
        raise typer.Exit(code=1)

    try:
        engine = SigmaEngine(rules)
        rules_info = engine.list_rules()
        table = Table(title="Reglas Sigma disponibles")
        table.add_column("Nombre", style="cyan")
        table.add_column("Técnica MITRE", style="magenta")
        table.add_column("Severidad", style="yellow")
        for info in rules_info:
            table.add_row(info["name"], info.get("mitre", "N/A"), info.get("severity", "N/A"))
        console.print(table)
    except Exception as e:
        console.print(f"[red]Error al listar reglas: {e}[/red]")
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
