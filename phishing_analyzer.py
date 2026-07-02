#!/usr/bin/env python3
"""
============================================================
PHISHING ANALYZER — CyberCorp S.A. SOC Toolkit
Analista: Katalina Sepúlveda López
Descripción: Analiza emails sospechosos extrayendo IOCs,
             validando headers SPF/DKIM/DMARC y consultando
             VirusTotal para calcular un score de riesgo.
============================================================
"""

import re
import json
import urllib.request
import urllib.error
import urllib.parse
import sys
import os
from datetime import datetime

# ─── CONFIGURACIÓN ────────────────────────────────────────
VIRUSTOTAL_API_KEY = os.environ.get("VT_API_KEY", "TU_API_KEY_AQUI")
VT_URL_REPORT      = "https://www.virustotal.com/vtapi/v2/url/report"
VT_IP_REPORT       = "https://www.virustotal.com/vtapi/v2/ip-address/report"

# ─── COLORES TERMINAL ─────────────────────────────────────
RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
BLUE   = "\033[94m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

# ─── BANNER ───────────────────────────────────────────────
BANNER = f"""
{BLUE}{BOLD}
╔══════════════════════════════════════════════════════╗
║          PHISHING ANALYZER — SOC Toolkit             ║
║          CyberCorp S.A. | Blue Team                  ║
║          Analista: Katalina Sepúlveda López           ║
╚══════════════════════════════════════════════════════╝
{RESET}"""


# ══════════════════════════════════════════════════════════
# 1. PARSER DE HEADERS DE EMAIL
# ══════════════════════════════════════════════════════════

def parse_email_headers(raw_headers: str) -> dict:
    """Extrae y analiza headers relevantes de un email."""
    headers = {}
    lines = raw_headers.strip().split("\n")

    current_key = None
    for line in lines:
        if line.startswith((" ", "\t")) and current_key:
            headers[current_key] += " " + line.strip()
        elif ":" in line:
            key, _, value = line.partition(":")
            current_key = key.strip().lower()
            headers[current_key] = value.strip()

    return headers


def analyze_headers(headers: dict) -> dict:
    """Analiza SPF, DKIM, DMARC y otros campos de seguridad."""
    results = {
        "from":          headers.get("from", "NO ENCONTRADO"),
        "reply_to":      headers.get("reply-to", None),
        "return_path":   headers.get("return-path", None),
        "received_spf":  headers.get("received-spf", "NO ENCONTRADO"),
        "dkim":          headers.get("dkim-signature", None),
        "dmarc":         headers.get("authentication-results", None),
        "x_mailer":      headers.get("x-mailer", None),
        "message_id":    headers.get("message-id", None),
        "subject":       headers.get("subject", "NO ENCONTRADO"),
        "date":          headers.get("date", "NO ENCONTRADO"),
        "warnings":      [],
        "score":         0,
    }

    # ── Verificar SPF ──────────────────────────────────────
    spf = results["received_spf"].lower()
    if "fail" in spf:
        results["warnings"].append("SPF FAIL — el dominio del remitente NO autoriza esta IP")
        results["score"] += 30
    elif "softfail" in spf:
        results["warnings"].append("SPF SOFTFAIL — posible spoofing del dominio")
        results["score"] += 15
    elif "pass" not in spf:
        results["warnings"].append("SPF ausente o desconocido")
        results["score"] += 10

    # ── Verificar DKIM ─────────────────────────────────────
    if not results["dkim"]:
        results["warnings"].append("DKIM ausente — email no está firmado digitalmente")
        results["score"] += 20

    # ── Verificar DMARC ────────────────────────────────────
    if results["dmarc"]:
        if "dmarc=fail" in results["dmarc"].lower():
            results["warnings"].append("DMARC FAIL — el email no pasa la política del dominio")
            results["score"] += 25
    else:
        results["warnings"].append("DMARC no encontrado en authentication-results")
        results["score"] += 10

    # ── Verificar discrepancia From/Reply-To ───────────────
    if results["reply_to"] and results["from"]:
        from_domain   = extract_domain(results["from"])
        reply_domain  = extract_domain(results["reply_to"])
        if from_domain and reply_domain and from_domain != reply_domain:
            results["warnings"].append(
                f"ALERTA: From ({from_domain}) ≠ Reply-To ({reply_domain}) — técnica común de phishing")
            results["score"] += 25

    # ── Verificar Return-Path ──────────────────────────────
    if results["return_path"] and results["from"]:
        rp_domain   = extract_domain(results["return_path"])
        from_domain = extract_domain(results["from"])
        if rp_domain and from_domain and rp_domain != from_domain:
            results["warnings"].append(
                f"Return-Path ({rp_domain}) ≠ From ({from_domain}) — posible spoofing")
            results["score"] += 15

    return results


# ══════════════════════════════════════════════════════════
# 2. EXTRACTOR DE IOCs
# ══════════════════════════════════════════════════════════

def extract_iocs(text: str) -> dict:
    """Extrae URLs, IPs, dominios y emails del cuerpo del mensaje."""

    # Patrón URLs
    url_pattern = re.compile(
        r'https?://[^\s<>"\']+|www\.[^\s<>"\']+',
        re.IGNORECASE
    )

    # Patrón IPs
    ip_pattern = re.compile(
        r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    )

    # Patrón emails
    email_pattern = re.compile(
        r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
    )

    # Patrón dominios sospechosos (sin http)
    domain_pattern = re.compile(
        r'\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|info|biz|xyz|top|click|link|tk|ml|ga|cf)\b',
        re.IGNORECASE
    )

    urls    = list(set(url_pattern.findall(text)))
    ips     = list(set(ip_pattern.findall(text)))
    emails  = list(set(email_pattern.findall(text)))
    domains = list(set(domain_pattern.findall(text)))

    # Filtrar IPs privadas/loopback
    public_ips = [ip for ip in ips if not is_private_ip(ip)]

    return {
        "urls":    urls,
        "ips":     public_ips,
        "emails":  emails,
        "domains": domains,
    }


def is_private_ip(ip: str) -> bool:
    """Verifica si una IP es privada."""
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        a = int(parts[0])
        b = int(parts[1])
        return (a == 10 or
                (a == 172 and 16 <= b <= 31) or
                (a == 192 and b == 168) or
                a == 127)
    except ValueError:
        return False


def extract_domain(address: str) -> str:
    """Extrae el dominio de una dirección de email o URL."""
    match = re.search(r'@([A-Za-z0-9.-]+)', address)
    if match:
        return match.group(1).lower()
    match = re.search(r'https?://([^/\s]+)', address)
    if match:
        return match.group(1).lower()
    return ""


# ══════════════════════════════════════════════════════════
# 3. DETECCIÓN DE PALABRAS CLAVE SOSPECHOSAS
# ══════════════════════════════════════════════════════════

PHISHING_KEYWORDS = {
    "urgencia": [
        "urgent", "urgente", "immediately", "inmediatamente",
        "expire", "expira", "suspended", "suspendida",
        "verify now", "verifique ahora", "action required",
        "acción requerida", "last chance", "última oportunidad"
    ],
    "credenciales": [
        "password", "contraseña", "username", "usuario",
        "login", "iniciar sesión", "credentials", "credenciales",
        "confirm your", "confirme su", "update your account"
    ],
    "financiero": [
        "bank", "banco", "account", "cuenta", "credit card",
        "tarjeta", "payment", "pago", "invoice", "factura",
        "wire transfer", "transferencia", "bitcoin", "crypto"
    ],
    "premios": [
        "winner", "ganador", "prize", "premio", "congratulations",
        "felicitaciones", "selected", "seleccionado", "free", "gratis"
    ],
}


def detect_keywords(text: str) -> dict:
    """Detecta palabras clave de phishing en el cuerpo del mensaje."""
    text_lower = text.lower()
    found = {}
    score = 0

    for category, keywords in PHISHING_KEYWORDS.items():
        matches = [kw for kw in keywords if kw in text_lower]
        if matches:
            found[category] = matches
            score += len(matches) * 5

    return {"found": found, "score": min(score, 40)}


# ══════════════════════════════════════════════════════════
# 4. CONSULTA VIRUSTOTAL (opcional si hay API key)
# ══════════════════════════════════════════════════════════

def check_url_virustotal(url: str) -> dict:
    """Consulta una URL en VirusTotal API v2."""
    if VIRUSTOTAL_API_KEY == "TU_API_KEY_AQUI":
        return {"error": "API key no configurada — exporta VT_API_KEY en tu terminal"}

    params = urllib.parse.urlencode({
        "apikey": VIRUSTOTAL_API_KEY,
        "resource": url
    }).encode()

    try:
        req = urllib.request.Request(VT_URL_REPORT, data=params, method="POST")
        with urllib.request.urlopen(req, timeout=10) as response:
            data = json.loads(response.read().decode())
            if data.get("response_code") == 1:
                return {
                    "url":        url,
                    "positives":  data.get("positives", 0),
                    "total":      data.get("total", 0),
                    "scan_date":  data.get("scan_date", "desconocido"),
                    "permalink":  data.get("permalink", ""),
                }
            return {"url": url, "error": "URL no encontrada en VirusTotal"}
    except urllib.error.URLError as e:
        return {"url": url, "error": f"Error de conexión: {e}"}
    except Exception as e:
        return {"url": url, "error": str(e)}


# ══════════════════════════════════════════════════════════
# 5. SCORING Y CLASIFICACIÓN
# ══════════════════════════════════════════════════════════

def calculate_risk(header_score: int, keyword_score: int, ioc_count: int, vt_positives: int = 0) -> dict:
    """Calcula el score de riesgo final."""
    ioc_score = min(ioc_count * 5, 20)
    vt_score  = min(vt_positives * 5, 30)
    total     = header_score + keyword_score + ioc_score + vt_score

    if total >= 70:
        level = "🔴 CRÍTICO"
        action = "Bloquear inmediatamente — notificar al usuario y escalar a Tier 2"
    elif total >= 45:
        level = "🟠 ALTO"
        action = "Mover a cuarentena — investigar antes de entregar al usuario"
    elif total >= 20:
        level = "🟡 MEDIO"
        action = "Marcar como sospechoso — revisar manualmente"
    else:
        level = "🟢 BAJO"
        action = "Probablemente legítimo — monitorear"

    return {
        "header_score":  header_score,
        "keyword_score": keyword_score,
        "ioc_score":     ioc_score,
        "vt_score":      vt_score,
        "total":         total,
        "level":         level,
        "action":        action,
    }


# ══════════════════════════════════════════════════════════
# 6. REPORTE
# ══════════════════════════════════════════════════════════

def print_separator(char="─", width=56):
    print(f"{BLUE}{char * width}{RESET}")


def generate_report(header_analysis: dict, iocs: dict, keywords: dict, risk: dict, vt_results: list):
    """Genera el reporte en terminal."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print(BANNER)
    print_separator("═")
    print(f"{BOLD}  REPORTE DE ANÁLISIS DE PHISHING{RESET}")
    print(f"  Timestamp: {timestamp}")
    print_separator("═")

    # ── HEADERS ───────────────────────────────────────────
    print(f"\n{BOLD}{CYAN}▶ ANÁLISIS DE HEADERS{RESET}")
    print_separator()
    print(f"  De:           {header_analysis['from']}")
    print(f"  Asunto:       {header_analysis['subject']}")
    print(f"  Fecha:        {header_analysis['date']}")
    if header_analysis['reply_to']:
        print(f"  Reply-To:     {RED}{header_analysis['reply_to']}{RESET}")
    if header_analysis['return_path']:
        print(f"  Return-Path:  {header_analysis['return_path']}")
    print(f"\n  SPF:          {header_analysis['received_spf']}")
    print(f"  DKIM:         {'✅ Presente' if header_analysis['dkim'] else '❌ Ausente'}")
    print(f"  DMARC:        {'✅ Presente' if header_analysis['dmarc'] else '❌ Ausente'}")

    if header_analysis['warnings']:
        print(f"\n  {YELLOW}⚠️  Alertas detectadas:{RESET}")
        for w in header_analysis['warnings']:
            print(f"    • {RED}{w}{RESET}")

    # ── IOCs ──────────────────────────────────────────────
    print(f"\n{BOLD}{CYAN}▶ IOCs EXTRAÍDOS{RESET}")
    print_separator()
    print(f"  URLs:      {len(iocs['urls'])}")
    for url in iocs['urls'][:5]:
        print(f"    → {YELLOW}{url}{RESET}")
    print(f"  IPs:       {len(iocs['ips'])}")
    for ip in iocs['ips']:
        print(f"    → {YELLOW}{ip}{RESET}")
    print(f"  Emails:    {len(iocs['emails'])}")
    for email in iocs['emails'][:3]:
        print(f"    → {YELLOW}{email}{RESET}")
    print(f"  Dominios:  {len(iocs['domains'])}")
    for d in iocs['domains'][:3]:
        print(f"    → {YELLOW}{d}{RESET}")

    # ── KEYWORDS ──────────────────────────────────────────
    print(f"\n{BOLD}{CYAN}▶ PALABRAS CLAVE SOSPECHOSAS{RESET}")
    print_separator()
    if keywords['found']:
        for cat, words in keywords['found'].items():
            print(f"  {cat.upper()}: {YELLOW}{', '.join(words)}{RESET}")
    else:
        print(f"  {GREEN}No se detectaron palabras clave de phishing{RESET}")

    # ── VIRUSTOTAL ────────────────────────────────────────
    if vt_results:
        print(f"\n{BOLD}{CYAN}▶ VIRUSTOTAL{RESET}")
        print_separator()
        for result in vt_results:
            if "error" in result:
                print(f"  {result.get('url', '')} → {YELLOW}{result['error']}{RESET}")
            else:
                positives = result.get('positives', 0)
                total     = result.get('total', 0)
                color     = RED if positives > 0 else GREEN
                print(f"  {result['url']}")
                print(f"    Detecciones: {color}{positives}/{total}{RESET}")
                if result.get('permalink'):
                    print(f"    Reporte: {result['permalink']}")

    # ── SCORE FINAL ───────────────────────────────────────
    print(f"\n{BOLD}{CYAN}▶ SCORE DE RIESGO{RESET}")
    print_separator("═")
    print(f"  Headers:       {risk['header_score']:3d} pts")
    print(f"  Keywords:      {risk['keyword_score']:3d} pts")
    print(f"  IOCs:          {risk['ioc_score']:3d} pts")
    print(f"  VirusTotal:    {risk['vt_score']:3d} pts")
    print_separator()
    total_color = RED if risk['total'] >= 45 else YELLOW if risk['total'] >= 20 else GREEN
    print(f"  TOTAL:         {total_color}{BOLD}{risk['total']:3d} pts{RESET}")
    print(f"\n  NIVEL:         {BOLD}{risk['level']}{RESET}")
    print(f"  ACCIÓN:        {risk['action']}")
    print_separator("═")

    # ── IOCs PARA BLOQUEO ─────────────────────────────────
    if risk['total'] >= 20:
        print(f"\n{BOLD}{CYAN}▶ IOCs RECOMENDADOS PARA BLOQUEO{RESET}")
        print_separator()
        if iocs['ips']:
            print(f"  IPs:    {', '.join(iocs['ips'])}")
        if iocs['domains']:
            print(f"  Dominios: {', '.join(iocs['domains'][:5])}")
        if iocs['urls']:
            print(f"  URLs:   {iocs['urls'][0]}{'...' if len(iocs['urls']) > 1 else ''}")
        print_separator("═")

    return risk['total']


def save_report_json(header_analysis, iocs, keywords, risk, output_file="phishing_report.json"):
    """Guarda el reporte en JSON para integración con SIEM."""
    report = {
        "timestamp":    datetime.now().isoformat(),
        "analyst":      "Katalina Sepúlveda López",
        "tool":         "phishing-analyzer v1.0",
        "headers":      {
            "from":       header_analysis["from"],
            "subject":    header_analysis["subject"],
            "spf":        header_analysis["received_spf"],
            "dkim":       "present" if header_analysis["dkim"] else "absent",
            "warnings":   header_analysis["warnings"],
        },
        "iocs":         iocs,
        "keywords":     keywords["found"],
        "risk": {
            "total":  risk["total"],
            "level":  risk["level"],
            "action": risk["action"],
        }
    }
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"\n  Reporte JSON guardado en: {output_file}")


# ══════════════════════════════════════════════════════════
# 7. MAIN
# ══════════════════════════════════════════════════════════

# Email de ejemplo para demo (si no se pasa un archivo)
DEMO_EMAIL = """From: security@paypa1-support.com
Reply-To: collect@evil-domain.xyz
Return-Path: <bounce@phish.tk>
Subject: URGENT: Your account will be suspended in 24 hours!
Date: Mon, 20 Jun 2026 03:14:22 +0000
Received-SPF: fail (domain of paypa1-support.com does not designate 192.168.56.30 as permitted sender)
Message-ID: <random123@phish.tk>
X-Mailer: PHPMailer 5.2.0

Dear customer,

Your account has been suspended due to suspicious activity.
You must verify your credentials immediately or your account will be permanently deleted.

Click here to verify: http://paypal-secure-login.xyz/verify?token=abc123
Or visit: http://194.5.78.22/phish/login.html

Enter your username and password to restore access.
This is urgent — last chance to save your account!

If you have questions, contact us at support@paypa1-support.com

IMPORTANT: Your credit card information may be at risk.
Please provide your account details immediately.

Best regards,
PayPal Security Team
"""


def main():
    print(BANNER)

    # Determinar fuente del email
    if len(sys.argv) > 1:
        filepath = sys.argv[1]
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                raw_email = f.read()
            print(f"{GREEN}  Analizando: {filepath}{RESET}\n")
        except FileNotFoundError:
            print(f"{RED}  Archivo no encontrado: {filepath}{RESET}")
            sys.exit(1)
    else:
        print(f"{YELLOW}  Modo demo — usando email de phishing de ejemplo{RESET}")
        print(f"  Uso real: python3 phishing_analyzer.py email.txt\n")
        raw_email = DEMO_EMAIL

    # Separar headers del cuerpo
    parts = raw_email.split("\n\n", 1)
    raw_headers = parts[0]
    body = parts[1] if len(parts) > 1 else ""
    full_text = raw_email

    # Análisis
    headers      = parse_email_headers(raw_headers)
    header_data  = analyze_headers(headers)
    iocs         = extract_iocs(full_text)
    keywords     = detect_keywords(body)

    # VirusTotal (solo si hay API key configurada)
    vt_results = []
    if VIRUSTOTAL_API_KEY != "TU_API_KEY_AQUI":
        for url in iocs['urls'][:3]:
            vt_results.append(check_url_virustotal(url))
    else:
        for url in iocs['urls'][:3]:
            vt_results.append({"url": url, "error": "Configura VT_API_KEY para consultar VirusTotal"})

    # Score y reporte
    risk = calculate_risk(
        header_score  = header_data['score'],
        keyword_score = keywords['score'],
        ioc_count     = len(iocs['urls']) + len(iocs['ips']),
        vt_positives  = sum(r.get('positives', 0) for r in vt_results if 'positives' in r)
    )

    generate_report(header_data, iocs, keywords, risk, vt_results)
    save_report_json(header_data, iocs, keywords, risk)


if __name__ == "__main__":
    main()
