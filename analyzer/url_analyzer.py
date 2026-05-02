"""
url_analyzer.py v3.0
====================
Perbaikan v3:
- URL regex diperluas untuk menangkap lebih banyak format
- Deteksi data: URI dan javascript: URI
- Punycode detection pada subdomain (bukan hanya prefix xn--)
- Improved shortener detection
"""

import urllib.parse
import idna
import re

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "s.id",
    "cutt.ly", "rb.gy", "ow.ly", "short.io", "tiny.cc",
    "is.gd", "v.gd", "bl.ink", "soo.gd", "clck.ru",
    "rebrand.ly", "shorturl.at", "lnkd.in",
]

DANGEROUS_EXTENSIONS = [
    '.apk', '.exe', '.scr', '.bat', '.cmd',
    '.vbs', '.ps1', '.msi', '.jar', '.dmg',
    '.hta', '.com', '.pif', '.lnk', '.iso',
]

MACRO_EXTENSIONS = [
    '.xlsm', '.docm', '.xlsb', '.pptm',
    '.xltm', '.dotm', '.xlam', '.ppam',
]

IMPERSONATED_BRANDS = [
    "shopee", "tokopedia", "gojek", "grab", "bca", "bri", "bni", "mandiri",
    "paypal", "apple", "google", "microsoft", "facebook", "whatsapp",
    "instagram", "netflix", "amazon", "dana", "ovo", "gopay",
    "linkedin", "twitter", "telegram", "zoom", "dropbox",
]


def _detect_file_risk(url: str) -> dict:
    """Deteksi ekstensi berbahaya atau bermakro pada URL."""
    url_lower = url.lower()
    clean_path = url_lower.split("?")[0].split("#")[0]

    dangerous = next((e for e in DANGEROUS_EXTENSIONS
                      if clean_path.endswith(e)), None)
    macro = next((e for e in MACRO_EXTENSIONS
                  if clean_path.endswith(e)), None)

    return {
        "has_dangerous_file": bool(dangerous),
        "dangerous_extension": dangerous or "-",
        "has_macro_file": bool(macro),
        "macro_extension": macro or "-",
    }


def _detect_deceptive_subdomain(domain: str) -> dict:
    """
    Deteksi subdomain menyamar: brand resmi dipakai sebagai subdomain
    pada domain yang tidak berafiliasi.
    """
    parts = domain.lower().split('.')
    if len(parts) < 3:
        return {"deceptive_subdomain": False, "impersonated_brand": "-", "real_domain": domain}

    subdomain_str = ".".join(parts[:-2])
    found_brand = next((b for b in IMPERSONATED_BRANDS if b in subdomain_str), None)

    return {
        "deceptive_subdomain": bool(found_brand),
        "impersonated_brand": found_brand or "-",
        "real_domain": ".".join(parts[-2:]),
    }


def _check_punycode_parts(domain: str) -> tuple:
    """
    Periksa punycode pada SEMUA bagian domain (termasuk subdomain).
    Returns (is_punycode, decoded_domain).
    """
    parts = domain.split(".")
    has_punycode = any(p.startswith("xn--") for p in parts)

    if not has_punycode:
        return False, domain

    decoded_parts = []
    for part in parts:
        if part.startswith("xn--"):
            try:
                decoded_parts.append(idna.decode(part))
            except Exception:
                decoded_parts.append(part)
        else:
            decoded_parts.append(part)

    return True, ".".join(decoded_parts)


def _detect_data_uri(url: str) -> bool:
    """Deteksi data: URI yang bisa menyembunyikan konten berbahaya."""
    return url.lower().strip().startswith("data:")


def _detect_javascript_uri(url: str) -> bool:
    """Deteksi javascript: URI."""
    return url.lower().strip().startswith("javascript:")


def analyze_urls(urls: list) -> list:
    results = []

    for url in urls:
        # Deteksi URI berbahaya
        is_data_uri = _detect_data_uri(url)
        is_js_uri = _detect_javascript_uri(url)

        if is_data_uri or is_js_uri:
            results.append({
                "url": url[:200],
                "domain": "data-uri" if is_data_uri else "javascript-uri",
                "risk_level": "TINGGI",
                "encoded": False,
                "encoded_chars": "-",
                "decoded": url[:200],
                "punycode": False,
                "punycode_decoded": "-",
                "cyrillic": False,
                "cyrillic_chars": "-",
                "shortlink": False,
                "shortener_used": "-",
                "has_dangerous_file": False,
                "dangerous_extension": "-",
                "has_macro_file": False,
                "macro_extension": "-",
                "deceptive_subdomain": False,
                "impersonated_brand": "-",
                "real_domain": "-",
                "is_data_uri": is_data_uri,
                "is_javascript_uri": is_js_uri,
            })
            continue

        # Domain extraction
        domain = url.split("/")[2] if "://" in url else url.split("/")[0]
        domain = domain.split(":")[0]

        # Encoding
        all_encodings = re.findall(r'%[0-9a-fA-F]{2}', url)
        encoded = bool(all_encodings)
        decoded = urllib.parse.unquote(url)

        # Punycode — sekarang cek SEMUA subdomain parts
        punycode, punycode_decoded = _check_punycode_parts(domain)

        # Cyrillic
        check_str = punycode_decoded if punycode else domain
        cyrillic_matches = list(set(re.findall(r'[\u0400-\u04FF]', check_str)))
        # Juga cek di decoded URL untuk karakter homograph
        cyrillic_in_url = list(set(re.findall(r'[\u0400-\u04FF]', decoded)))
        all_cyrillic = list(set(cyrillic_matches + cyrillic_in_url))
        cyrillic = bool(all_cyrillic)

        # Shortlink
        shortener_used = next(
            (s for s in SHORTENERS if domain == s or domain.endswith(f".{s}")),
            None
        )

        # File Risk
        file_risk = _detect_file_risk(url)

        # Deceptive Subdomain
        deceptive = _detect_deceptive_subdomain(domain)

        # Risk Level per URL
        risk_score = 0
        if punycode or cyrillic:
            risk_score += 3
        if file_risk["has_dangerous_file"]:
            risk_score += 3
        if file_risk["has_macro_file"]:
            risk_score += 2
        if deceptive["deceptive_subdomain"]:
            risk_score += 2
        if shortener_used:
            risk_score += 1
        if encoded:
            risk_score += 1

        if risk_score >= 3:
            risk_level = "TINGGI"
        elif risk_score >= 1:
            risk_level = "SEDANG"
        else:
            risk_level = "RENDAH"

        results.append({
            "url": url,
            "domain": domain,
            "risk_level": risk_level,
            "encoded": encoded,
            "encoded_chars": ", ".join(set(all_encodings)) if all_encodings else "-",
            "decoded": decoded,
            "punycode": punycode,
            "punycode_decoded": punycode_decoded if punycode else "-",
            "cyrillic": cyrillic,
            "cyrillic_chars": ", ".join(all_cyrillic) if all_cyrillic else "-",
            "shortlink": bool(shortener_used),
            "shortener_used": shortener_used or "-",
            **file_risk,
            **deceptive,
            "is_data_uri": False,
            "is_javascript_uri": False,
        })

    return results
