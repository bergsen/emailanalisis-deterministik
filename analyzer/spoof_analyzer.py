"""
spoof_analyzer.py v3.0
======================
Perbaikan v3:
- Analisis Received header chain (hop analysis)
- Deteksi Reply-To mismatch
- Penalti untuk auth status "missing" (semua missing = rentan)
- Fallback regex diperluas ke seluruh teks (bukan hanya 1000 char)
- Analisis X-Mailer header
"""

import email
from email.policy import default
import re


def get_root_domain(domain: str) -> str | None:
    if not domain:
        return None
    domain = domain.lower().strip()
    parts = domain.split('.')
    if len(parts) <= 2:
        return domain
    if parts[-2] in ('co', 'com', 'ac', 'go', 'net', 'org', 'sch', 'or') and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def extract_domain(header_value: str) -> str | None:
    if not header_value:
        return None
    match = re.search(r'<([^>]+)>', header_value)
    email_address = match.group(1) if match else header_value.strip()
    if '@' in email_address:
        return email_address.split('@')[-1].strip().rstrip('>')
    return None


def parse_auth_result(auth_results_header: str) -> dict:
    result = {"spf": "missing", "dkim": "missing", "dmarc": "missing"}
    if not auth_results_header:
        return result
    text = auth_results_header.lower()
    for proto in ("spf", "dkim", "dmarc"):
        match = re.search(rf'{proto}=(\S+)', text)
        if match:
            val = re.sub(r'[;,\s].*$', '', match.group(1))
            result[proto] = val
    return result


def _parse_received_chain(msg) -> list:
    """
    Parse semua Received headers untuk membangun hop chain.
    Returns list of dicts dengan server info dan timestamps.
    """
    received_headers = msg.get_all("Received", [])
    chain = []

    for i, header in enumerate(received_headers):
        hop = {
            "index": i + 1,
            "raw": str(header)[:300],
            "from_server": "",
            "by_server": "",
            "protocol": "",
            "suspicious": False,
            "reason": "",
        }

        header_text = str(header)

        # Extract "from" server
        from_match = re.search(r'from\s+(\S+)', header_text, re.IGNORECASE)
        if from_match:
            hop["from_server"] = from_match.group(1).strip("()[]")

        # Extract "by" server
        by_match = re.search(r'by\s+(\S+)', header_text, re.IGNORECASE)
        if by_match:
            hop["by_server"] = by_match.group(1).strip("()[]")

        # Extract protocol
        proto_match = re.search(r'with\s+(E?SMTP\S*)', header_text, re.IGNORECASE)
        if proto_match:
            hop["protocol"] = proto_match.group(1)

        # Deteksi anomali: IP private di public chain
        private_ip = re.search(
            r'(?:10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)',
            header_text
        )
        if private_ip and i < len(received_headers) - 1:
            hop["suspicious"] = True
            hop["reason"] = f"IP private ({private_ip.group()}) di hop eksternal"

        # Deteksi server generik/mencurigakan
        if hop["from_server"]:
            server_lower = hop["from_server"].lower()
            if re.match(r'^\d+\.\d+\.\d+\.\d+$', server_lower):
                hop["suspicious"] = True
                hop["reason"] = "Server menggunakan IP langsung tanpa hostname"
            elif any(s in server_lower for s in ["localhost", "unknown", "[127."]):
                hop["suspicious"] = True
                hop["reason"] = "Hostname mencurigakan (localhost/unknown)"

        chain.append(hop)

    return chain


def _analyze_reply_to(msg, from_domain: str) -> dict:
    """Analisis Reply-To header untuk mismatch detection."""
    reply_to = msg.get("Reply-To", "")
    if not reply_to:
        return {
            "reply_to": "",
            "reply_to_domain": "",
            "reply_to_mismatch": False,
        }

    reply_domain = extract_domain(reply_to)
    root_reply = get_root_domain(reply_domain) if reply_domain else None
    root_from = get_root_domain(from_domain) if from_domain else None

    mismatch = bool(root_reply and root_from and root_reply != root_from)

    return {
        "reply_to": reply_to,
        "reply_to_domain": reply_domain or "",
        "reply_to_mismatch": mismatch,
    }


def _analyze_x_mailer(msg) -> dict:
    """Analisis X-Mailer header."""
    x_mailer = msg.get("X-Mailer", "")
    if not x_mailer:
        return {"x_mailer": "", "suspicious_mailer": False}

    suspicious = False
    mailer_lower = x_mailer.lower()

    # Deteksi tool yang sering digunakan untuk spam/phishing
    suspicious_tools = [
        "phpmailer", "swiftmailer", "mass mailer", "bulk",
        "king", "turbo", "atomic", "group mail", "dark",
    ]
    for tool in suspicious_tools:
        if tool in mailer_lower:
            suspicious = True
            break

    return {
        "x_mailer": x_mailer,
        "suspicious_mailer": suspicious,
    }


def analyze_headers(raw_email_text: str) -> dict:
    msg = email.message_from_string(raw_email_text, policy=default)

    from_header = msg.get('From', '')
    return_path = msg.get('Return-Path', '')
    auth_results = msg.get('Authentication-Results', '')

    # FALLBACK — diperluas ke seluruh teks
    if not from_header:
        fallback_match = re.search(
            r'<([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})>'
            r'|([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})',
            raw_email_text
        )
        if fallback_match:
            from_header = fallback_match.group(1) or fallback_match.group(2)
            if not return_path:
                return_path = from_header

    from_domain = extract_domain(from_header)
    return_domain = extract_domain(return_path)
    root_from = get_root_domain(from_domain)
    root_return = get_root_domain(return_domain)

    domain_mismatch = bool(root_from and root_return and root_from != root_return)
    parsed = parse_auth_result(auth_results)

    spf_status = parsed["spf"]
    spf_fail = spf_status not in ("pass", "neutral", "missing")
    dkim_status = parsed["dkim"]
    dkim_fail = dkim_status not in ("pass", "missing")
    dmarc_status = parsed["dmarc"]
    dmarc_fail = dmarc_status not in ("pass", "missing")

    # Semua missing = rentan (baru v3)
    all_missing = (
        spf_status == "missing"
        and dkim_status == "missing"
        and dmarc_status == "missing"
    )

    # Received chain analysis (baru v3)
    received_chain = _parse_received_chain(msg)
    suspicious_hops = [h for h in received_chain if h["suspicious"]]

    # Reply-To analysis (baru v3)
    reply_to_info = _analyze_reply_to(msg, from_domain)

    # X-Mailer analysis (baru v3)
    x_mailer_info = _analyze_x_mailer(msg)

    # Status autentikasi
    if spf_fail or dkim_fail or dmarc_fail:
        auth_summary = "GAGAL AUTENTIKASI / PALSU"
        auth_class = "text-danger"
    elif all_missing:
        auth_summary = "TIDAK ADA AUTENTIKASI (RENTAN)"
        auth_class = "text-warning"
    elif dmarc_status == "missing" or dkim_status == "missing":
        auth_summary = "AUTENTIKASI LEMAH (Tanpa DKIM/DMARC)"
        auth_class = "text-warning"
    else:
        auth_summary = "VALID & AMAN"
        auth_class = "text-success"

    return {
        "from_header":      from_header or "Tidak Ditemukan",
        "return_path":      return_path or "Tidak Ditemukan",
        "auth_results":     auth_results or "Tidak ada protokol terdeteksi (Teks/PDF Bebas)",
        "from_domain":      from_domain or "-",
        "return_domain":    return_domain or "-",
        "root_from":        root_from or "-",
        "root_return":      root_return or "-",
        "domain_mismatch":  domain_mismatch,
        "spf_status":       spf_status,
        "dkim_status":      dkim_status,
        "dmarc_status":     dmarc_status,
        "spf_fail":         spf_fail,
        "dkim_fail":        dkim_fail,
        "dmarc_fail":       dmarc_fail,
        "spf_missing":      spf_status == "missing",
        "dkim_missing":     dkim_status == "missing",
        "dmarc_missing":    dmarc_status == "missing",
        "all_auth_missing": all_missing,
        "auth_summary":     auth_summary,
        "auth_class":       auth_class,
        # v3: Received chain
        "received_chain":     received_chain,
        "received_hop_count": len(received_chain),
        "suspicious_hops":    suspicious_hops,
        "has_suspicious_hops": len(suspicious_hops) > 0,
        # v3: Reply-To
        **reply_to_info,
        # v3: X-Mailer
        **x_mailer_info,
    }
