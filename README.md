![banner](docs/banner.png)

## Arquitectura

![architecture](docs/architecture.png)

## Demo

![demo](docs/demo.png)

> 🇬🇧 Read this in [English](README.en.md).

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.11](https://img.shields.io/badge/python-3.11-blue.svg)](https://www.python.org/downloads/release/python-3110/)
[![Tests](https://img.shields.io/badge/tests-passing-brightgreen.svg)](https://github.com/javiergarrido/kerbewatch/actions)

# KerbeWatch

KerbeWatch es una herramienta de detección de ataques Kerberoasting y AS-REP Roasting en entornos Windows, basada en el análisis de eventos de seguridad (EventID 4768 y 4769) y reglas Sigma personalizadas. Proporciona alertas enriquecidas con contexto MITRE ATT&CK y recomendaciones de remediación.

## El problema: Kerberoasting y AS-REP Roasting

Kerberoasting (T1558.003) es una técnica de post-explotación en la que un atacante con credenciales de dominio solicita tickets de servicio (TGS) para cuentas con SPN registrado. Estos tickets se cifran con el hash de la contraseña de la cuenta de servicio, que el atacante puede extraer y crackear offline para obtener credenciales en texto claro. 

AS-REP Roasting (T1558.004) explota cuentas que tienen deshabilitada la preautenticación Kerberos. Un atacante puede solicitar un ticket TGT para estas cuentas sin autenticarse previamente, recibiendo un mensaje AS-REP cifrado con el hash de la contraseña, que también puede crackearse offline.

Ambos ataques son sigilosos, no requieren interacción con el sistema objetivo y a menudo pasan desapercibidos para las soluciones tradicionales. La detección se basa en patrones anómalos en los eventos de solicitud de tickets, como el uso de cifrados débiles (RC4) o volúmenes inusuales de solicitudes.

## Motivación Blue Team

Los equipos de Blue Team necesitan herramientas ligeras y efectivas para detectar estas técnicas en sus entornos. KerbeWatch nace para cubrir ese hueco: procesa eventos nativos de Windows, aplica reglas Sigma personalizables y genera alertas accionables. Su diseño modular facilita la integración en pipelines de detección existentes y su validación mediante tests automatizados garantiza la fiabilidad de las detecciones.

## Arquitectura

```mermaid
flowchart LR
    A[Eventos .evtx o JSON] --> B[evtx_parser.py]
    B --> C[event_normalizer.py]
    C --> D[sigma_engine.py]
    D --> E[alert_model.py]
    E --> F[reporter.py]
    F --> G[Alertas JSON / Tabla]
    R[rules/*.yml] --> D
```

El pipeline es lineal: los eventos se parsean, normalizan, evalúan contra reglas Sigma y finalmente se generan alertas enriquecidas. Las reglas se cargan dinámicamente desde el directorio `rules/`.

## Instalación

1. Clona el repositorio:
   ```bash
   git clone https://github.com/javiergarrido/kerbewatch.git
   cd kerbewatch
   ```

2. Crea y activa un entorno virtual:
   ```bash
   python3.11 -m venv venv
   source venv/bin/activate  # En Windows: venv\Scripts\activate
   ```

3. Instala las dependencias:
   ```bash
   pip install -r requirements.txt
   ```

## Uso

KerbeWatch expone una CLI con tres subcomandos: `scan`, `validate-rules` y `list-rules`.

### scan

Analiza un fichero de eventos y genera alertas.

```bash
python src/main.py scan --input mock_data/sample_events.json --output alerts.json
```

Salida esperada (tabla formateada con rich):

```
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Alerta                                                                     ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ Regla: Kerberoasting RC4                                                   │
│ Técnica: T1558.003                                                         │
│ Cuenta: svc_sql                                                           │
│ Servicio: MSSQLSvc/dbserver.domain.local:1433                             │
│ Cifrado: 0x17 (RC4)                                                       │
│ Severidad: HIGH                                                           │
│ Recomendación: Rotar contraseña de la cuenta de servicio y revisar SPNs.  │
└────────────────────────────────────────────────────────────────────────────┘
```

### validate-rules

Valida la sintaxis de las reglas Sigma en el directorio `rules/`.

```bash
python src/main.py validate-rules --rules-dir rules/
```

Salida esperada:

```
[+] Regla 'kerberoasting_rc4.yml' válida.
[+] Regla 'asrep_roasting.yml' válida.
[+] Regla 'kerberoasting_volume.yml' válida.
Todas las reglas son correctas.
```

### list-rules

Lista las reglas disponibles con su técnica MITRE asociada.

```bash
python src/main.py list-rules --rules-dir rules/
```

Salida esperada:

```
Reglas disponibles:
- Kerberoasting RC4 (T1558.003)
- AS-REP Roasting (T1558.004)
- Kerberoasting Volume (T1558.003)
```

## Datos de ejemplo

El directorio `mock_data/` contiene eventos sintéticos que simulan solicitudes Kerberos maliciosas y benignas. Puedes usar `mock_data/sample_events.json` para probar el pipeline sin necesidad de un Domain Controller real.

## MITRE ATT&CK

| Técnica | ID | Campo del evento que la identifica |
|---------|----|-------------------------------------|
| Kerberoasting | T1558.003 | `ticket_encryption_type` = 0x17 (RC4) en EventID 4769, o volumen anómalo de solicitudes TGS para una misma cuenta. |
| AS-REP Roasting | T1558.004 | `pre_auth_type` = 0 (sin preautenticación) en EventID 4768. |

## Formato de reglas Sigma

Las reglas se escriben en YAML siguiendo el estándar Sigma. Ejemplo de `rules/kerberoasting_rc4.yml`:

```yaml
title: Kerberoasting RC4
id: 1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d
status: experimental
description: Detecta solicitudes de ticket de servicio (TGS) con cifrado RC4, indicativo de Kerberoasting.
references:
  - https://attack.mitre.org/techniques/T1558/003/
author: Javier Garrido Ortiz
date: 2025-01-01
tags:
  - attack.t1558.003
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    TicketEncryptionType: '0x17'
  condition: selection
falsepositives:
  - Aplicaciones legacy que requieren RC4
level: high
```

## Tests

Ejecuta la suite de tests con pytest:

```bash
pytest tests/ -v
```

Los tests cubren el parseo de eventos, la normalización, el motor de reglas, la generación de alertas y un test de integración end-to-end.

## Uso responsable

KerbeWatch está diseñado para fines defensivos y debe utilizarse únicamente en entornos autorizados. El uso indebido para atacar sistemas sin permiso es ilegal y contrario a la ética. Los autores no se hacen responsables del mal uso de esta herramienta.

## Licencia

Este proyecto se distribuye bajo la licencia MIT. Consulta el archivo [LICENSE](LICENSE) para más detalles.