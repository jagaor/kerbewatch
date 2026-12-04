![banner](docs/banner.png)

## Architecture

![architecture](docs/architecture.png)

## Demo

![demo](docs/demo.png)

> 🇪🇸 Read this in [Spanish](README.md).

# KerbeWatch

KerbeWatch detects Kerberoasting and AS-REP Roasting attacks from Windows event logs. It parses native `.evtx` files or pre-exported JSON events, normalizes Kerberos ticket requests (EventIDs 4768 and 4769), evaluates them against custom Sigma rules, and produces enriched alerts with MITRE ATT&CK references and remediation guidance.

It is designed to run offline against exported logs or mock data, so you can validate detection logic without direct access to a Domain Controller.

## Why KerbeWatch

Kerberoasting and AS-REP Roasting are credential-theft techniques that abuse legitimate Kerberos flows. Attackers request service tickets (TGS) or pre-authentication-free TGTs and crack them offline. The signal lives in the ticket encryption type, the requested service, the pre-authentication flag, and request volume per account. KerbeWatch focuses on exactly those fields.

## Features

- Parses native `.evtx` files with `python-evtx` and JSON exports.
- Filters only EventID 4768 (TGT) and 4769 (TGS).
- Normalizes raw events into a validated internal schema using `jsonschema`.
- Evaluates events against Sigma YAML rules loaded at runtime with `pySigma`.
- Builds enriched alert objects with severity, MITRE technique, remediation, and a deduplication hash.
- Outputs structured JSON and/or a formatted table via `rich`.
- Ships mock events and an automated test suite (unit + end-to-end).

## Requirements

- Python 3.11
- Dependencies listed in `requirements.txt`:
  - sigma-cli 1.x
  - pySigma 0.11
  - pySigma-backend-elasticsearch
  - python-evtx 0.8
  - pytest 8.x
  - PyYAML 6.x
  - rich 13.x
  - typer 0.12
  - jsonschema 4.x

## Installation

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

The CLI is exposed through `src/main.py` using `typer`. It provides three subcommands: `scan`, `validate-rules`, and `list-rules`.

### scan

Run the full pipeline against an `.evtx` file or a JSON export.

```bash
# Scan a native Windows event log
python src/main.py scan --input /path/to/Security.evtx

# Scan a JSON export of events
python src/main.py scan --input mock_data/sample_events.json

# Emit structured JSON alerts to a file
python src/main.py scan --input mock_data/sample_events.json --output alerts.json

# Print a formatted table instead of JSON
python src/main.py scan --input mock_data/sample_events.json --format table
```

### validate-rules

Validate every Sigma rule in `rules/` for syntax and required metadata.

```bash
python src/main.py validate-rules
```

### list-rules

List loaded rules with their MITRE technique and severity.

```bash
python src/main.py list-rules
```

## Project layout

```
src/
  main.py              # CLI entry point (typer)
  evtx_parser.py       # Parses .evtx / JSON, filters EventID 4768 and 4769
  event_normalizer.py  # Maps raw events to the internal schema (jsonschema)
  sigma_engine.py      # Loads and evaluates Sigma rules with pySigma
  alert_model.py       # Enriched alert dataclasses + deduplication hash
  reporter.py          # JSON and rich table output
rules/
  kerberoasting_rc4.yml
  asrep_roasting.yml
  kerberoasting_volume.yml
mock_data/
  sample_events.json
```

## Detection rules

KerbeWatch ships three Sigma rules:

- `kerberoasting_rc4.yml`: flags TGS requests (4769) using RC4 encryption, a common Kerberoasting indicator.
- `asrep_roasting.yml`: flags TGT requests (4768) without pre-authentication, the AS-REP Roasting signal.
- `kerberoasting_volume.yml`: flags an unusual volume of TGS requests per account in a short window.

Rules are plain YAML and can be extended or replaced. Each rule declares its MITRE technique and severity in metadata.

## Internal event schema

Every normalized event contains:

- `timestamp`
- `event_id`
- `account_name`
- `service_name`
- `ticket_encryption_type`
- `pre_auth_type`
- `client_address`
- `domain`

The schema is validated with `jsonschema` before rule evaluation.

## Testing

```bash
pytest
```

The suite covers parsing, normalization, rule matching, alert generation, and a full end-to-end pipeline run using the mock data.

## Configuration

No secrets are hardcoded. Paths to rules and input files are provided via CLI flags or environment variables. Set `KERBEWATCH_RULES_DIR` to override the default `rules/` directory.

## License

See `LICENSE`.

## Author

Javier Garrido Ortiz
