# 📧 Phishing Analyzer — SOC Toolkit

![Python](https://img.shields.io/badge/Python-3.8+-blue?style=flat-square&logo=python)
![MITRE](https://img.shields.io/badge/MITRE-T1566_Phishing-red?style=flat-square)
![VirusTotal](https://img.shields.io/badge/API-VirusTotal-blue?style=flat-square)
![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square)

Herramienta de análisis de emails sospechosos para analistas SOC. Extrae IOCs, valida headers SPF/DKIM/DMARC, detecta palabras clave de phishing y calcula un score de riesgo. Integración opcional con VirusTotal API.

---

## 🔍 ¿Qué analiza?

```
Email sospechoso
       │
       ├── Headers ──────── SPF / DKIM / DMARC
       │                    From vs Reply-To vs Return-Path
       │
       ├── IOCs ─────────── URLs maliciosas
       │                    IPs públicas
       │                    Dominios sospechosos
       │                    Emails involucrados
       │
       ├── Keywords ──────── Urgencia / Credenciales
       │                     Financiero / Premios
       │
       └── VirusTotal ────── Lookup de URLs e IPs
                             Score de detecciones
```

---

## 🚀 Instalación y uso

```bash
# Clonar el repositorio
git clone https://github.com/kelsllopez/phishing-analyzer.git
cd phishing-analyzer

# Sin dependencias externas — solo Python 3.8+

# Modo demo (email de phishing de ejemplo incluido)
python3 phishing_analyzer.py

# Analizar un email real (exportado como .txt)
python3 phishing_analyzer.py email_sospechoso.txt

# Con VirusTotal API (gratis en virustotal.com)
export VT_API_KEY="tu_api_key_aqui"
python3 phishing_analyzer.py email_sospechoso.txt
```

---

## 📊 Output de ejemplo

```
╔══════════════════════════════════════════════════════╗
║          PHISHING ANALYZER — SOC Toolkit             ║
╚══════════════════════════════════════════════════════╝

▶ ANÁLISIS DE HEADERS
─────────────────────────────────────────────────────
  De:       security@paypa1-support.com
  Asunto:   URGENT: Your account will be suspended!
  Reply-To: collect@evil-domain.xyz   ← SOSPECHOSO
  SPF:      fail
  DKIM:     ❌ Ausente
  DMARC:    ❌ Ausente

  ⚠️  Alertas detectadas:
    • SPF FAIL — el dominio NO autoriza esta IP
    • DKIM ausente — email no firmado digitalmente
    • From (paypa1-support.com) ≠ Reply-To (evil-domain.xyz)

▶ IOCs EXTRAÍDOS
─────────────────────────────────────────────────────
  URLs:      2
    → http://paypal-secure-login.xyz/verify?token=abc123
    → http://194.5.78.22/phish/login.html
  IPs:       1
    → 194.5.78.22

▶ SCORE DE RIESGO
════════════════════════════════════════════════════
  Headers:        65 pts
  Keywords:       35 pts
  IOCs:           15 pts
  VirusTotal:      0 pts
  ────────────────────────
  TOTAL:         115 pts

  NIVEL:   🔴 CRÍTICO
  ACCIÓN:  Bloquear inmediatamente — escalar a Tier 2
```

---

## 🗂️ Estructura del proyecto

```
phishing-analyzer/
├── phishing_analyzer.py     # Script principal
├── samples/
│   ├── phishing_sample.txt  # Email de phishing de ejemplo
│   └── legitimate_sample.txt# Email legítimo de ejemplo
├── reports/
│   └── phishing_report.json # Output JSON generado
└── README.md
```

---

## ⚙️ Sistema de scoring

| Componente | Puntos | Criterio |
|---|---|---|
| SPF FAIL | +30 | Dominio no autoriza la IP |
| SPF SOFTFAIL | +15 | Posible spoofing |
| DKIM ausente | +20 | Email sin firma digital |
| DMARC FAIL | +25 | No pasa política del dominio |
| From ≠ Reply-To | +25 | Técnica común de phishing |
| Keywords urgencia | +5 c/u | "urgent", "expira", etc |
| Keywords credenciales | +5 c/u | "password", "login", etc |
| Por cada IOC | +5 | URLs, IPs maliciosas |
| VirusTotal hit | +5 c/u | Detección por antivirus |

| Score | Nivel | Acción |
|---|---|---|
| 0–19 | 🟢 Bajo | Probablemente legítimo |
| 20–44 | 🟡 Medio | Revisar manualmente |
| 45–69 | 🟠 Alto | Mover a cuarentena |
| 70+ | 🔴 Crítico | Bloquear + escalar a Tier 2 |

---

## 🔧 Técnicas MITRE ATT&CK detectadas

| Técnica | ID | Descripción |
|---|---|---|
| Phishing | T1566 | Email de phishing genérico |
| Spearphishing Link | T1566.002 | URLs maliciosas en el cuerpo |
| Email Spoofing | T1078 | From ≠ Reply-To / SPF FAIL |

---

## 📄 Output JSON (para SIEM)

El script genera automáticamente `phishing_report.json` para integrar con Wazuh u otro SIEM:

```json
{
  "timestamp": "2026-06-20T03:14:22",
  "analyst": "Katalina Sepúlveda López",
  "headers": {
    "from": "security@paypa1-support.com",
    "spf": "fail",
    "dkim": "absent",
    "warnings": ["SPF FAIL", "DKIM ausente", "From ≠ Reply-To"]
  },
  "iocs": {
    "urls": ["http://paypal-secure-login.xyz/verify"],
    "ips": ["194.5.78.22"]
  },
  "risk": {
    "total": 115,
    "level": "🔴 CRÍTICO",
    "action": "Bloquear inmediatamente — escalar a Tier 2"
  }
}
```

---

## 👩‍💻 Sobre este proyecto

Desarrollado como parte del portafolio SOC Junior. Herramienta real usada en el home lab de CyberCorp S.A. para triaje de emails sospechosos.

📧 kels.sepulvedaa@gmail.com | 📍 Valdivia/Temuco, Chile
