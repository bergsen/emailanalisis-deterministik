"""
attachment_analyzer.py — Analisis Attachment Email
==================================================
Mengekstrak dan menganalisis attachment dari file EML.
Mendeteksi file berbahaya, makro, dan attachment mencurigakan.
"""

import email
from email.policy import default as default_policy
import re
import hashlib

# ──────────────────────────────────────────────
# Konstanta
# ──────────────────────────────────────────────
DANGEROUS_EXTENSIONS = {
    '.exe', '.scr', '.bat', '.cmd', '.vbs', '.vbe',
    '.js', '.jse', '.wsf', '.wsh', '.ps1', '.psc1',
    '.msi', '.msp', '.jar', '.com', '.pif', '.cpl',
    '.apk', '.dmg', '.iso', '.img', '.hta', '.inf',
    '.reg', '.rgs', '.sct', '.shb', '.shs', '.lnk',
}

MACRO_EXTENSIONS = {
    '.xlsm', '.docm', '.pptm', '.xlsb',
    '.xltm', '.dotm', '.xlam', '.ppam',
    '.xla', '.dot',
}

ARCHIVE_EXTENSIONS = {
    '.zip', '.rar', '.7z', '.tar', '.gz', '.bz2',
    '.cab', '.arj', '.ace',
}

SUSPICIOUS_CONTENT_TYPES = {
    'application/x-msdownload',
    'application/x-executable',
    'application/x-dosexec',
    'application/hta',
    'application/x-msi',
    'application/java-archive',
}

# Double extension patterns (e.g., document.pdf.exe)
DOUBLE_EXT_PATTERN = re.compile(
    r'\.\w{2,5}\.(exe|scr|bat|cmd|vbs|js|ps1|msi|jar|apk|hta|com|pif|lnk)$',
    re.IGNORECASE
)


def analyze_attachments(raw_email_text: str) -> dict:
    """
    Analisis attachment dari raw email text (format EML).
    Returns dict dengan daftar attachment dan risk assessment.
    """
    result = {
        "attachments": [],
        "total_count": 0,
        "dangerous_count": 0,
        "macro_count": 0,
        "archive_count": 0,
        "suspicious_count": 0,
        "has_dangerous": False,
        "has_macro": False,
        "has_double_extension": False,
        "risk_summary": "RENDAH",
    }

    try:
        msg = email.message_from_string(raw_email_text, policy=default_policy)
    except Exception:
        return result

    for part in msg.walk():
        content_disposition = str(part.get("Content-Disposition", ""))
        content_type = part.get_content_type() or ""
        filename = part.get_filename()

        if not filename and "attachment" not in content_disposition.lower():
            continue

        if not filename:
            filename = "unnamed_attachment"

        filename_lower = filename.lower()
        ext = ""
        dot_pos = filename_lower.rfind(".")
        if dot_pos >= 0:
            ext = filename_lower[dot_pos:]

        # Determine size
        payload = part.get_payload(decode=True)
        size = len(payload) if payload else 0

        # Compute hash
        file_hash = ""
        if payload:
            file_hash = hashlib.sha256(payload).hexdigest()[:16]

        # Risk assessment per attachment
        is_dangerous = ext in DANGEROUS_EXTENSIONS
        is_macro = ext in MACRO_EXTENSIONS
        is_archive = ext in ARCHIVE_EXTENSIONS
        is_suspicious_type = content_type.lower() in SUSPICIOUS_CONTENT_TYPES
        has_double_ext = bool(DOUBLE_EXT_PATTERN.search(filename_lower))

        risk_level = "RENDAH"
        risk_reasons = []

        if is_dangerous or has_double_ext:
            risk_level = "TINGGI"
            if is_dangerous:
                risk_reasons.append(f"Ekstensi berbahaya ({ext})")
            if has_double_ext:
                risk_reasons.append("Double extension terdeteksi")
        elif is_macro:
            risk_level = "TINGGI"
            risk_reasons.append(f"File bermakro ({ext})")
        elif is_suspicious_type:
            risk_level = "SEDANG"
            risk_reasons.append(f"Content-type mencurigakan ({content_type})")
        elif is_archive:
            risk_level = "SEDANG"
            risk_reasons.append(f"File arsip ({ext}) — bisa menyembunyikan malware")

        attachment_info = {
            "filename": filename,
            "extension": ext or "-",
            "content_type": content_type,
            "size_bytes": size,
            "size_display": _format_size(size),
            "hash_sha256_short": file_hash,
            "is_dangerous": is_dangerous,
            "is_macro": is_macro,
            "is_archive": is_archive,
            "has_double_extension": has_double_ext,
            "risk_level": risk_level,
            "risk_reasons": risk_reasons,
        }

        result["attachments"].append(attachment_info)

        if is_dangerous or has_double_ext:
            result["dangerous_count"] += 1
        if is_macro:
            result["macro_count"] += 1
        if is_archive:
            result["archive_count"] += 1
        if is_suspicious_type:
            result["suspicious_count"] += 1

    result["total_count"] = len(result["attachments"])
    result["has_dangerous"] = result["dangerous_count"] > 0
    result["has_macro"] = result["macro_count"] > 0
    result["has_double_extension"] = any(
        a["has_double_extension"] for a in result["attachments"]
    )

    # Overall risk
    if result["has_dangerous"] or result["has_double_extension"]:
        result["risk_summary"] = "TINGGI"
    elif result["has_macro"]:
        result["risk_summary"] = "TINGGI"
    elif result["suspicious_count"] > 0 or result["archive_count"] > 0:
        result["risk_summary"] = "SEDANG"

    return result


def _format_size(size_bytes: int) -> str:
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    else:
        return f"{size_bytes / (1024 * 1024):.1f} MB"
