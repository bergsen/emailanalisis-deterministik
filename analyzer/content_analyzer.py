"""
content_analyzer.py v5.0 — Analisis Konten Body Email
======================================================
Perbaikan v5.0:
- Menggunakan SE_TAXONOMY dari rag_engine.py sebagai sumber keyword tunggal
- Deteksi keyword menggunakan substring matching (konsisten dengan rag_engine)
- Menghapus regex patterns — mengurangi false positive dan mismatch output
- Menambahkan kategori: authority, secrecy (sesuai SE_TAXONOMY)
- Output key disesuaikan: fear (bukan threat), reward (bukan reward_scam)
"""

import re
from analyzer.rag_engine import SE_TAXONOMY


def _match_taxonomy_keywords(text_lower: str, tactic_key: str) -> tuple:
    """
    Cocokkan keyword dari SE_TAXONOMY untuk satu kategori.
    Menggunakan substring matching yang sama dengan rag_engine.detect_social_engineering.
    Returns (count, matched_keywords_list).
    """
    tactic_info = SE_TAXONOMY.get(tactic_key, {})
    matched = set()

    for word in tactic_info.get("indicators_id", []):
        if word.lower() in text_lower:
            matched.add(word)

    for word in tactic_info.get("indicators_en", []):
        if word.lower() in text_lower:
            matched.add(word)

    matched_list = sorted(matched)
    return len(matched_list), matched_list


# Pola yang mengindikasikan email LEGITIMATE (mengurangi false positive)
LEGITIMATE_KEYWORDS_ID = [
    "jika anda tidak melakukan",
    "hubungi kami",
    "hubungi customer service",
    "pesanan anda telah",
    "transaksi anda telah",
    "terima kasih atas pembayaran",
    "terima kasih atas pesanan",
    "tidak perlu tindakan",
    "syarat dan ketentuan",
    "berhenti berlangganan",
]

LEGITIMATE_KEYWORDS_EN = [
    "if you did not",
    "if you didn't",
    "contact us",
    "contact customer service",
    "your order has been",
    "your transaction has been",
    "thank you for your payment",
    "thank you for your order",
    "no action needed",
    "no action is needed",
    "terms and conditions",
    "unsubscribe",
]


def _count_legitimate_signals(text_lower: str) -> int:
    """Hitung jumlah pola legitimate dalam teks."""
    count = 0
    for phrase in LEGITIMATE_KEYWORDS_ID:
        if phrase.lower() in text_lower:
            count += 1
    for phrase in LEGITIMATE_KEYWORDS_EN:
        if phrase.lower() in text_lower:
            count += 1
    return count


def analyze_content(email_text: str) -> dict:
    """
    Analisis konten body email untuk deteksi pola phishing.
    Menggunakan SE_TAXONOMY keyword matching (sinkron dengan rag_engine).
    Returns dict dengan temuan per kategori.
    """
    if not email_text:
        return _empty_result()

    # Ambil body saja (skip headers jika ada)
    body = email_text
    header_end = email_text.find("\n\n")
    if header_end > 0 and header_end < len(email_text) // 2:
        body = email_text[header_end:]

    text_lower = body.lower()

    # Legitimate signal count
    legit_signals = _count_legitimate_signals(text_lower)

    # Deteksi per kategori SE_TAXONOMY
    urg_count, urg_matches = _match_taxonomy_keywords(text_lower, "urgency")
    fear_count, fear_matches = _match_taxonomy_keywords(text_lower, "fear")
    auth_count, auth_matches = _match_taxonomy_keywords(text_lower, "authority")
    reward_count, reward_matches = _match_taxonomy_keywords(text_lower, "reward")
    secrecy_count, secrecy_matches = _match_taxonomy_keywords(text_lower, "secrecy")
    cred_count, cred_matches = _match_taxonomy_keywords(text_lower, "credential_request")

    # Link-text mismatch (dalam HTML)
    link_mismatches = _detect_link_text_mismatch(email_text)

    # Hidden form detection
    has_hidden_form = bool(re.search(
        r'<form[^>]*>|<input[^>]*type=["\']hidden["\']',
        email_text, re.IGNORECASE
    ))

    # Tracking pixel detection
    has_tracking_pixel = bool(re.search(
        r'<img[^>]*(width|height)=["\']?[01]["\']?[^>]*(width|height)=["\']?[01]["\']?',
        email_text, re.IGNORECASE
    ))

    # Calculate risk indicators
    total_indicators = (urg_count + fear_count + auth_count +
                        reward_count + secrecy_count + cred_count)
    has_link_mismatch = len(link_mismatches) > 0

    return {
        "urgency": {
            "count": urg_count,
            "matches": urg_matches,
            "detected": urg_count > 0,
        },
        "fear": {
            "count": fear_count,
            "matches": fear_matches,
            "detected": fear_count > 0,
        },
        "authority": {
            "count": auth_count,
            "matches": auth_matches,
            "detected": auth_count > 0,
        },
        "reward": {
            "count": reward_count,
            "matches": reward_matches,
            "detected": reward_count > 0,
        },
        "secrecy": {
            "count": secrecy_count,
            "matches": secrecy_matches,
            "detected": secrecy_count > 0,
        },
        "credential_request": {
            "count": cred_count,
            "matches": cred_matches,
            "detected": cred_count > 0,
        },
        "link_text_mismatch": {
            "count": len(link_mismatches),
            "details": link_mismatches[:3],
            "detected": has_link_mismatch,
        },
        "has_hidden_form": has_hidden_form,
        "has_tracking_pixel": has_tracking_pixel,
        "total_indicators": total_indicators,
        "legitimate_signals": legit_signals,
        "risk_summary": _classify_content_risk(
            urg_count, fear_count, auth_count, cred_count,
            reward_count, secrecy_count,
            has_link_mismatch, legit_signals
        ),
    }


def _detect_link_text_mismatch(text: str) -> list:
    """Deteksi link dimana displayed text berbeda signifikan dari href."""
    mismatches = []
    pattern = r'<a[^>]*href=["\']([^"\']+)["\'][^>]*>([^<]+)</a>'
    for match in re.finditer(pattern, text, re.IGNORECASE):
        href = match.group(1).strip().lower()
        display = match.group(2).strip().lower()

        if not (display.startswith("http") or display.startswith("www")):
            continue

        href_domain = _extract_simple_domain(href)
        display_domain = _extract_simple_domain(display)

        if href_domain and display_domain and href_domain != display_domain:
            mismatches.append({
                "displayed": display[:80],
                "actual_href": href[:80],
                "display_domain": display_domain,
                "href_domain": href_domain,
            })

    return mismatches


def _extract_simple_domain(url: str) -> str:
    """Extract domain sederhana dari URL."""
    url = url.lower().strip()
    if "://" in url:
        url = url.split("://", 1)[1]
    return url.split("/")[0].split(":")[0].split("?")[0]


def _classify_content_risk(urgency, fear, authority, cred, reward, secrecy,
                           link_mismatch, legit_signals=0) -> str:
    """Klasifikasi risiko berdasarkan kombinasi indikator konten."""
    score = 0

    # Urgency
    if urgency >= 3:
        score += 3
    elif urgency >= 2:
        score += 2
    elif urgency >= 1:
        score += 1

    # Fear / Ancaman
    if fear >= 2:
        score += 3
    elif fear >= 1:
        score += 1

    # Authority / Impersonasi
    if authority >= 2:
        score += 2
    elif authority >= 1:
        score += 1

    # Credential request
    if cred >= 2:
        score += 3
    elif cred >= 1:
        score += 2

    # Reward / Iming-iming
    if reward >= 2:
        score += 3
    elif reward >= 1:
        score += 1

    # Secrecy / Kerahasiaan
    if secrecy >= 2:
        score += 2
    elif secrecy >= 1:
        score += 1

    if link_mismatch:
        score += 2

    # Kurangi jika ada sinyal legitimate
    score -= legit_signals

    if score >= 5:
        return "TINGGI"
    elif score >= 2:
        return "SEDANG"
    return "RENDAH"


def _empty_result() -> dict:
    return {
        "urgency": {"count": 0, "matches": [], "detected": False},
        "fear": {"count": 0, "matches": [], "detected": False},
        "authority": {"count": 0, "matches": [], "detected": False},
        "reward": {"count": 0, "matches": [], "detected": False},
        "secrecy": {"count": 0, "matches": [], "detected": False},
        "credential_request": {"count": 0, "matches": [], "detected": False},
        "link_text_mismatch": {"count": 0, "details": [], "detected": False},
        "has_hidden_form": False,
        "has_tracking_pixel": False,
        "total_indicators": 0,
        "legitimate_signals": 0,
        "risk_summary": "RENDAH",
    }
