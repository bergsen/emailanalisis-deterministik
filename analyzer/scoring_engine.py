"""
scoring_engine.py v4.0 — Mesin Scoring Deterministik (Improved Accuracy)
=========================================================================
Formula:
    S_total = max(min(S_A + S_B + S_C + S_D + BONUS, 100), 0)

Perbaikan v4.0:
- Auth pass bonus: SPF+DKIM+DMARC pass → pengurang skor (-15)
- Whitelist bonus: domain terpercaya → pengurang skor (-10)
- Urgency threshold dinaikkan (minimal 2 match agar terpicu)
- Credential request memperhitungkan konteks legitimate
- all_auth_missing penalti dikurangi (5 dari 12)
- Legitimate context awareness untuk mengurangi false positive
- URLScan.io integration di S_C
"""

from urllib.parse import urlparse


# ──────────────────────────────────────────────
# Konstanta
# ──────────────────────────────────────────────
WEIGHTS = {
    # S_A — Autentikasi & Behavioral
    "dmarc_fail":          {"score": 20, "label": "DMARC gagal/tidak ada",          "category": "S_A"},
    "spf_fail":            {"score": 15, "label": "SPF gagal/tidak ada",             "category": "S_A"},
    "dkim_fail":           {"score": 10, "label": "DKIM gagal/tidak ada",            "category": "S_A"},
    "domain_mismatch":     {"score": 15, "label": "Domain From ≠ Return-Path",       "category": "S_A"},
    "all_auth_missing":    {"score":  8, "label": "Autentikasi tidak tersedia (input teks)",  "category": "S_A"},
    "reply_to_mismatch":   {"score": 10, "label": "Reply-To ≠ From (mencurigakan)", "category": "S_A"},
    "suspicious_hop":      {"score":  8, "label": "Received header mencurigakan",   "category": "S_A"},
    "suspicious_mailer":   {"score":  5, "label": "X-Mailer mencurigakan",          "category": "S_A"},
    "urgency_detected":    {"score":  8, "label": "Pola urgensi/tekanan terdeteksi", "category": "S_A"},
    "credential_request":  {"score": 10, "label": "Permintaan kredensial terdeteksi", "category": "S_A"},

    # S_B — URL, Attachment & Content
    "punycode":            {"score": 25, "label": "Homograph / Punycode (kritis)",   "category": "S_B"},
    "cyrillic":            {"score": 25, "label": "Karakter Cyrillic (kritis)",      "category": "S_B"},
    "dangerous_ext":       {"score": 30, "label": "File payload berbahaya",          "category": "S_B"},
    "macro_ext":           {"score": 20, "label": "Dokumen bermakro",                "category": "S_B"},
    "shortlink":           {"score":  8, "label": "URL shortener terdeteksi",        "category": "S_B"},
    "encoded_auth_fail":   {"score":  8, "label": "URL encoding + auth gagal",       "category": "S_B"},
    "data_uri":            {"score": 25, "label": "Data URI berbahaya terdeteksi",   "category": "S_B"},
    "js_uri":              {"score": 25, "label": "JavaScript URI terdeteksi",       "category": "S_B"},
    "attachment_dangerous": {"score": 25, "label": "Attachment file berbahaya",      "category": "S_B"},
    "attachment_macro":    {"score": 20, "label": "Attachment dokumen bermakro",      "category": "S_B"},
    "double_extension":    {"score": 20, "label": "Attachment double extension",     "category": "S_B"},
    "deceptive_subdomain": {"score": 15, "label": "Subdomain menyamar brand",       "category": "S_B"},
    "threat_language":     {"score":  8, "label": "Bahasa ancaman/intimidasi",       "category": "S_B"},
    "reward_scam_pattern": {"score": 10, "label": "Pola scam hadiah/undian",         "category": "S_B"},
    "link_text_mismatch":  {"score": 12, "label": "Teks link ≠ tujuan sebenarnya",  "category": "S_B"},

    # S_C — Domain & IP Reputation
    "very_new_domain":     {"score": 20, "label": "Domain sangat baru (< 30 hari)",  "category": "S_C"},
    "new_domain":          {"score": 10, "label": "Domain baru (30–90 hari)",        "category": "S_C"},
    "ip_not_found":        {"score":  5, "label": "IP server tidak ditemukan",       "category": "S_C"},
    "virustotal_hit":      {"score": 15, "label": "Terdeteksi di VirusTotal",        "category": "S_C"},
    "abuseipdb_hit":       {"score": 12, "label": "IP dilaporkan di AbuseIPDB",      "category": "S_C"},
    "abuseipdb_high":      {"score": 20, "label": "IP reputasi sangat buruk (AbuseIPDB > 50)", "category": "S_C"},
    "tor_exit_node":       {"score": 10, "label": "IP adalah Tor exit node",        "category": "S_C"},
    "urlscan_malicious":   {"score": 15, "label": "Terdeteksi berbahaya di URLScan.io", "category": "S_C"},

    # S_D — Redirect
    "cross_domain_redirect": {"score": 10, "label": "Redirect lintas domain",       "category": "S_D"},
    "url_unreachable":       {"score":  5, "label": "URL tidak dapat dijangkau",     "category": "S_D"},
    "long_redirect_chain":   {"score":  8, "label": "Rantai redirect terlalu panjang", "category": "S_D"},
}

CAPS = {"S_A": 50, "S_B": 35, "S_C": 25, "S_D": 15}

# Bonus (pengurang skor) untuk indikator legitimate
BONUS_AUTH_ALL_PASS = -15
BONUS_WHITELISTED   = -10
BONUS_AUTH_PARTIAL  = -5


# ──────────────────────────────────────────────
# Fungsi Utilitas
# ──────────────────────────────────────────────
def _get_netloc(url: str) -> str:
    try:
        return urlparse(url).netloc or url.split("/")[0]
    except Exception:
        return ""


def _flag(key: str, detail: str = "") -> dict:
    w = WEIGHTS[key]
    return {
        "key": key,
        "category": w["category"],
        "label": w["label"] + (f" — {detail}" if detail else ""),
        "weight": w["score"],
    }


def _bonus_flag(label: str, bonus: int) -> dict:
    return {
        "key": "bonus",
        "category": "BONUS",
        "label": label,
        "weight": bonus,
    }


# ──────────────────────────────────────────────
# Sub-Scorer per Komponen
# ──────────────────────────────────────────────
def _score_auth(spoof: dict, rag_context: dict = None,
                content_analysis: dict = None) -> tuple:
    """S_A: Autentikasi Email & Behavioral Indicators."""
    flags = []
    s = 0
    is_whitelisted = (rag_context or {}).get("is_whitelisted", False)

    auth_all_pass = (
        spoof.get("spf_status") == "pass"
        and spoof.get("dkim_status") == "pass"
        and spoof.get("dmarc_status") == "pass"
    )

    # Kegagalan Protokol
    if spoof.get("dmarc_fail"):
        s += WEIGHTS["dmarc_fail"]["score"]
        flags.append(_flag("dmarc_fail"))

    if spoof.get("spf_fail"):
        s += WEIGHTS["spf_fail"]["score"]
        flags.append(_flag("spf_fail"))

    if spoof.get("dkim_fail"):
        s += WEIGHTS["dkim_fail"]["score"]
        flags.append(_flag("dkim_fail"))

    # All auth missing — penalti rendah, skip jika whitelisted
    if spoof.get("all_auth_missing"):
        if not is_whitelisted:
            s += WEIGHTS["all_auth_missing"]["score"]
            flags.append(_flag("all_auth_missing"))

    # Domain Mismatch
    if spoof.get("domain_mismatch"):
        if spoof.get("dmarc_status") == "pass" or is_whitelisted:
            pass
        else:
            s += WEIGHTS["domain_mismatch"]["score"]
            flags.append(_flag("domain_mismatch",
                               f"{spoof.get('root_from', '-')} ≠ {spoof.get('root_return', '-')}"))

    # Reply-To mismatch
    if spoof.get("reply_to_mismatch"):
        s += WEIGHTS["reply_to_mismatch"]["score"]
        flags.append(_flag("reply_to_mismatch",
                           f"Reply-To: {spoof.get('reply_to_domain', '-')}"))

    # Suspicious Received hops
    if spoof.get("has_suspicious_hops"):
        s += WEIGHTS["suspicious_hop"]["score"]
        hop_count = len(spoof.get("suspicious_hops", []))
        flags.append(_flag("suspicious_hop", f"{hop_count} hop(s) mencurigakan"))

    # X-Mailer mencurigakan
    if spoof.get("suspicious_mailer"):
        s += WEIGHTS["suspicious_mailer"]["score"]
        flags.append(_flag("suspicious_mailer", spoof.get("x_mailer", "")))

    # Content Analysis — Behavioral Indicators
    if content_analysis:
        is_likely_legit = auth_all_pass or is_whitelisted

        # Urgency — butuh minimal 2 match, atau 3 jika likely legit
        urgency = content_analysis.get("urgency", {})
        urgency_threshold = 3 if is_likely_legit else 2
        if urgency.get("detected") and urgency.get("count", 0) >= urgency_threshold:
            s += WEIGHTS["urgency_detected"]["score"]
            matches = ", ".join(urgency.get("matches", [])[:3])
            flags.append(_flag("urgency_detected", matches))

        # Permintaan kredensial — skip jika likely legit dan hanya 1 match
        cred = content_analysis.get("credential_request", {})
        if cred.get("detected"):
            cred_count = cred.get("count", 0)
            if is_likely_legit and cred_count <= 1:
                pass
            else:
                s += WEIGHTS["credential_request"]["score"]
                matches = ", ".join(cred.get("matches", [])[:3])
                flags.append(_flag("credential_request", matches))

    return min(s, CAPS["S_A"]), flags


def _score_urls(url_list: list, spoof: dict,
                attachment_analysis: dict = None,
                content_analysis: dict = None) -> tuple:
    """S_B: Analisis URL, Attachment & Content Patterns."""
    flags = []
    s = 0
    seen = set()

    auth_fail = spoof.get("spf_fail") or spoof.get("dkim_fail")

    for item in url_list:
        if item.get("is_data_uri") and "data_uri" not in seen:
            seen.add("data_uri")
            s += WEIGHTS["data_uri"]["score"]
            flags.append(_flag("data_uri"))

        if item.get("is_javascript_uri") and "js_uri" not in seen:
            seen.add("js_uri")
            s += WEIGHTS["js_uri"]["score"]
            flags.append(_flag("js_uri"))

        if item.get("punycode") and "punycode" not in seen:
            seen.add("punycode")
            s += WEIGHTS["punycode"]["score"]
            flags.append(_flag("punycode", item.get("punycode_decoded", "")))

        if item.get("cyrillic") and "cyrillic" not in seen:
            seen.add("cyrillic")
            s += WEIGHTS["cyrillic"]["score"]
            flags.append(_flag("cyrillic", item.get("cyrillic_chars", "")))

        if item.get("has_dangerous_file") and "dangerous_ext" not in seen:
            seen.add("dangerous_ext")
            s += WEIGHTS["dangerous_ext"]["score"]
            flags.append(_flag("dangerous_ext", item.get("dangerous_extension", "")))

        if item.get("has_macro_file") and "macro_ext" not in seen:
            seen.add("macro_ext")
            s += WEIGHTS["macro_ext"]["score"]
            flags.append(_flag("macro_ext", item.get("macro_extension", "")))

        if item.get("shortlink") and "shortlink" not in seen:
            seen.add("shortlink")
            s += WEIGHTS["shortlink"]["score"]
            flags.append(_flag("shortlink", item.get("shortener_used", "")))

        if item.get("deceptive_subdomain") and "deceptive_subdomain" not in seen:
            seen.add("deceptive_subdomain")
            s += WEIGHTS["deceptive_subdomain"]["score"]
            flags.append(_flag("deceptive_subdomain",
                               f"{item.get('impersonated_brand', '')} @ {item.get('real_domain', '')}"))

        if item.get("encoded") and auth_fail and "encoded_auth_fail" not in seen:
            seen.add("encoded_auth_fail")
            s += WEIGHTS["encoded_auth_fail"]["score"]
            flags.append(_flag("encoded_auth_fail"))

    # Attachment scoring
    if attachment_analysis:
        if attachment_analysis.get("has_dangerous") and "attachment_dangerous" not in seen:
            seen.add("attachment_dangerous")
            s += WEIGHTS["attachment_dangerous"]["score"]
            count = attachment_analysis.get("dangerous_count", 0)
            flags.append(_flag("attachment_dangerous", f"{count} file berbahaya"))

        if attachment_analysis.get("has_macro") and "attachment_macro" not in seen:
            seen.add("attachment_macro")
            s += WEIGHTS["attachment_macro"]["score"]
            count = attachment_analysis.get("macro_count", 0)
            flags.append(_flag("attachment_macro", f"{count} file bermakro"))

        if attachment_analysis.get("has_double_extension") and "double_extension" not in seen:
            seen.add("double_extension")
            s += WEIGHTS["double_extension"]["score"]
            flags.append(_flag("double_extension"))

    # Content Patterns
    if content_analysis:
        threat = content_analysis.get("fear", {})
        if threat.get("detected") and threat.get("count", 0) >= 2 and "threat_language" not in seen:
            seen.add("threat_language")
            s += WEIGHTS["threat_language"]["score"]
            matches = ", ".join(threat.get("matches", [])[:3])
            flags.append(_flag("threat_language", matches))

        reward = content_analysis.get("reward", {})
        if reward.get("detected") and reward.get("count", 0) >= 2 and "reward_scam_pattern" not in seen:
            seen.add("reward_scam_pattern")
            s += WEIGHTS["reward_scam_pattern"]["score"]
            matches = ", ".join(reward.get("matches", [])[:3])
            flags.append(_flag("reward_scam_pattern", matches))

        ltm = content_analysis.get("link_text_mismatch", {})
        if ltm.get("detected") and "link_text_mismatch" not in seen:
            seen.add("link_text_mismatch")
            s += WEIGHTS["link_text_mismatch"]["score"]
            flags.append(_flag("link_text_mismatch",
                               f"{ltm.get('count', 0)} mismatch"))

    return min(s, CAPS["S_B"]), flags


def _score_domain(domain_info: dict) -> tuple:
    """S_C: Reputasi Domain & IP."""
    flags = []
    s = 0

    all_results = domain_info.get("all_results", [domain_info])
    primary = domain_info.get("primary", domain_info)

    age = primary.get("domain_age")
    if age not in ("-", None, ""):
        try:
            age_int = int(age)
            if age_int < 30:
                s += WEIGHTS["very_new_domain"]["score"]
                flags.append(_flag("very_new_domain", f"{age_int} hari"))
            elif age_int < 90:
                s += WEIGHTS["new_domain"]["score"]
                flags.append(_flag("new_domain", f"{age_int} hari"))
        except (ValueError, TypeError):
            pass

    if primary.get("ip_address") in ("Tidak Ditemukan", None, "", "N/A"):
        s += WEIGHTS["ip_not_found"]["score"]
        flags.append(_flag("ip_not_found"))

    total_vt = domain_info.get("total_vt_positives",
                               primary.get("virustotal_positives", 0)) or 0
    max_vt = domain_info.get("max_vt_positives", total_vt)

    if max_vt > 0:
        vt_weight = WEIGHTS["virustotal_hit"]["score"]
        if max_vt >= 3:
            vt_weight = 25
        s += vt_weight
        flags.append({**_flag("virustotal_hit", f"{max_vt} engine(s)"), "weight": vt_weight})

    max_abuse = domain_info.get("max_abuseipdb_score", 0)
    if max_abuse <= 0:
        max_abuse = primary.get("abuseipdb_score", 0) or 0

    if max_abuse > 50:
        s += WEIGHTS["abuseipdb_high"]["score"]
        flags.append(_flag("abuseipdb_high", f"skor {max_abuse}%"))
    elif max_abuse > 0 or domain_info.get("has_abuseipdb_hit", False):
        s += WEIGHTS["abuseipdb_hit"]["score"]
        abuse_reports = sum(r.get("abuseipdb_reports", 0) for r in all_results)
        flags.append(_flag("abuseipdb_hit", f"{abuse_reports} laporan"))

    for r in all_results:
        if r.get("abuseipdb_is_tor"):
            s += WEIGHTS["tor_exit_node"]["score"]
            flags.append(_flag("tor_exit_node"))
            break

    # URLScan.io
    if domain_info.get("has_urlscan_malicious", False):
        s += WEIGHTS["urlscan_malicious"]["score"]
        flags.append(_flag("urlscan_malicious"))

    return min(s, CAPS["S_C"]), flags


def _score_redirect(all_redirects: list) -> tuple:
    """S_D: Rantai Redirect."""
    flags = []
    s = 0

    if not all_redirects:
        return 0, []

    seen_flags = set()

    for redirect_result in all_redirects:
        chain = redirect_result.get("chain", [])
        if not chain:
            continue

        if redirect_result.get("has_cross_domain") and "cross_domain_redirect" not in seen_flags:
            first_domain = _get_netloc(chain[0].get("url", ""))
            last_domain = _get_netloc(chain[-1].get("url", ""))
            s += WEIGHTS["cross_domain_redirect"]["score"]
            seen_flags.add("cross_domain_redirect")
            flags.append(_flag("cross_domain_redirect", f"{first_domain} → {last_domain}"))

        if len(chain) > 5 and "long_redirect_chain" not in seen_flags:
            s += WEIGHTS["long_redirect_chain"]["score"]
            seen_flags.add("long_redirect_chain")
            flags.append(_flag("long_redirect_chain", f"{len(chain)} hops"))

        for r in chain:
            status = str(r.get("status", "")).lower()
            if "error" in status or "unreachable" in status or status.startswith(('4', '5')):
                if "url_unreachable" not in seen_flags:
                    s += WEIGHTS["url_unreachable"]["score"]
                    seen_flags.add("url_unreachable")
                    flags.append(_flag("url_unreachable", f"HTTP {status}"))
                break

    return min(s, CAPS["S_D"]), flags


def _calculate_bonus(spoof: dict, rag_context: dict = None) -> tuple:
    """Hitung bonus (pengurang skor) untuk indikator legitimate."""
    bonus = 0
    bonus_flags = []
    is_whitelisted = (rag_context or {}).get("is_whitelisted", False)

    auth_all_pass = (
        spoof.get("spf_status") == "pass"
        and spoof.get("dkim_status") == "pass"
        and spoof.get("dmarc_status") == "pass"
    )

    if auth_all_pass:
        bonus += BONUS_AUTH_ALL_PASS
        bonus_flags.append(_bonus_flag(
            "SPF+DKIM+DMARC semua PASS (email terautentikasi penuh)", BONUS_AUTH_ALL_PASS
        ))
    elif spoof.get("spf_status") == "pass":
        bonus += BONUS_AUTH_PARTIAL
        bonus_flags.append(_bonus_flag(
            "SPF pass (autentikasi parsial)", BONUS_AUTH_PARTIAL
        ))

    if is_whitelisted:
        bonus += BONUS_WHITELISTED
        bonus_flags.append(_bonus_flag(
            "Domain pengirim terdaftar di whitelist layanan resmi", BONUS_WHITELISTED
        ))

    return bonus, bonus_flags


# ──────────────────────────────────────────────
# Entry Point
# ──────────────────────────────────────────────
def calculate_score(spoof_analysis: dict,
                    url_analysis: list,
                    domain_info: dict,
                    redirect_results: list,
                    attachment_analysis: dict = None,
                    rag_context: dict = None,
                    content_analysis: dict = None) -> dict:
    """
    Hitung skor risiko secara deterministik.
    S_total = max(min(S_A + S_B + S_C + S_D + BONUS, 100), 0)
    """
    s_a, f_a = _score_auth(spoof_analysis, rag_context, content_analysis)
    s_b, f_b = _score_urls(url_analysis, spoof_analysis,
                           attachment_analysis, content_analysis)
    s_c, f_c = _score_domain(domain_info)
    s_d, f_d = _score_redirect(redirect_results)

    bonus, bonus_flags = _calculate_bonus(spoof_analysis, rag_context)

    raw_total = s_a + s_b + s_c + s_d
    total = max(min(raw_total + bonus, 100), 0)

    if total <= 25:
        status, warna = "AMAN", "green"
    elif total <= 65:
        status, warna = "MENCURIGAKAN", "orange"
    else:
        status, warna = "BERBAHAYA", "red"

    breakdown = {
        "S_A": {"label": "Autentikasi Email",  "score": s_a, "max": CAPS["S_A"], "flags": f_a},
        "S_B": {"label": "Analisis URL & File", "score": s_b, "max": CAPS["S_B"], "flags": f_b},
        "S_C": {"label": "Reputasi Domain & IP", "score": s_c, "max": CAPS["S_C"], "flags": f_c},
        "S_D": {"label": "Rantai Redirect",      "score": s_d, "max": CAPS["S_D"], "flags": f_d},
    }

    if bonus_flags:
        breakdown["BONUS"] = {
            "label": "Bonus Legitimasi",
            "score": bonus,
            "max": 0,
            "flags": bonus_flags,
        }

    return {
        "total_score": total,
        "raw_score": raw_total,
        "bonus": bonus,
        "status": status,
        "warna": warna,
        "breakdown": breakdown,
        "all_flags": f_a + f_b + f_c + f_d + bonus_flags,
    }
