"""
rag_engine.py — Retrieval-Augmented Generation Engine
=====================================================
Knowledge base lokal untuk augmentasi prompt LLM.
Menggunakan TF-IDF similarity untuk pencarian pola phishing
tanpa dependency berat (ChromaDB/FAISS opsional di production).
"""

import os
import json
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

# ──────────────────────────────────────────────
# Knowledge Base — Phishing Patterns
# ──────────────────────────────────────────────
PHISHING_KNOWLEDGE_BASE = [
    {
        "id": "PHISH-001",
        "category": "credential_harvest",
        "pattern": "Akun Anda akan dinonaktifkan. Segera verifikasi identitas Anda dengan mengklik tautan di bawah.",
        "tactic": "urgency + fear",
        "description": "Email meminta verifikasi akun dengan ancaman penonaktifan — teknik credential harvesting klasik.",
        "risk": "TINGGI"
    },
    {
        "id": "PHISH-002",
        "category": "credential_harvest",
        "pattern": "Your account has been suspended due to suspicious activity. Click here to restore access immediately.",
        "tactic": "urgency + authority",
        "description": "Impersonasi layanan resmi dengan ancaman suspend akun — memancing korban memasukkan kredensial.",
        "risk": "TINGGI"
    },
    {
        "id": "PHISH-003",
        "category": "payment_scam",
        "pattern": "Pembayaran Anda gagal diproses. Perbarui metode pembayaran sekarang untuk menghindari pemutusan layanan.",
        "tactic": "urgency + financial_fear",
        "description": "Scam pembayaran — mengarahkan korban ke form palsu untuk mencuri data kartu kredit.",
        "risk": "TINGGI"
    },
    {
        "id": "PHISH-004",
        "category": "bec",
        "pattern": "Hai, ini CEO. Saya butuh transfer dana mendesak ke rekening vendor baru. Jangan diskusikan dengan siapapun dulu.",
        "tactic": "authority + secrecy + urgency",
        "description": "Business Email Compromise (BEC) — impersonasi eksekutif perusahaan untuk transfer dana.",
        "risk": "TINGGI"
    },
    {
        "id": "PHISH-005",
        "category": "malware_delivery",
        "pattern": "Terlampir faktur pembayaran bulan ini. Silakan buka file terlampir untuk detail.",
        "tactic": "curiosity + routine",
        "description": "Pengiriman malware via attachment berkedok faktur/invoice — file biasanya .xlsm, .docm, atau .exe.",
        "risk": "TINGGI"
    },
    {
        "id": "PHISH-006",
        "category": "reward_scam",
        "pattern": "Selamat! Anda terpilih memenangkan hadiah Rp 50.000.000. Klaim sekarang dengan mengisi data diri.",
        "tactic": "reward + greed",
        "description": "Scam hadiah palsu — memancing korban memberikan data pribadi atau membayar biaya klaim.",
        "risk": "TINGGI"
    },
    {
        "id": "PHISH-007",
        "category": "credential_harvest",
        "pattern": "Aktivitas login tidak biasa terdeteksi di akun Anda. Jika ini bukan Anda, segera amankan akun.",
        "tactic": "fear + urgency",
        "description": "Notifikasi keamanan palsu — mengarahkan ke halaman login palsu untuk mencuri password.",
        "risk": "TINGGI"
    },
    {
        "id": "PHISH-008",
        "category": "spear_phishing",
        "pattern": "Dokumen kontrak kerjasama telah diperbarui. Review dan tanda tangani sebelum deadline besok.",
        "tactic": "authority + deadline",
        "description": "Spear phishing bertarget — menggunakan konteks bisnis spesifik untuk meningkatkan kredibilitas.",
        "risk": "TINGGI"
    },
    {
        "id": "PHISH-009",
        "category": "tech_support_scam",
        "pattern": "Komputer Anda terinfeksi virus. Hubungi teknisi kami di nomor berikut untuk perbaikan segera.",
        "tactic": "fear + authority",
        "description": "Scam dukungan teknis — mengarahkan korban menghubungi scammer yang akan meminta akses remote.",
        "risk": "SEDANG"
    },
    {
        "id": "PHISH-010",
        "category": "legitimate_marketing",
        "pattern": "Promo spesial akhir tahun! Diskon hingga 50% untuk semua produk. Kunjungi toko kami sekarang.",
        "tactic": "reward + scarcity",
        "description": "Email marketing legitimate — promosi normal dari brand resmi dengan tracking links.",
        "risk": "RENDAH"
    },
    {
        "id": "PHISH-011",
        "category": "legitimate_notification",
        "pattern": "Pesanan Anda #12345 telah dikirim. Lacak pengiriman Anda melalui tautan berikut.",
        "tactic": "informational",
        "description": "Notifikasi pengiriman legitimate — biasanya dari e-commerce resmi dengan tracking links.",
        "risk": "RENDAH"
    },
    {
        "id": "PHISH-012",
        "category": "credential_harvest",
        "pattern": "Password Anda akan kedaluwarsa dalam 24 jam. Klik di sini untuk memperbarui password.",
        "tactic": "urgency + routine",
        "description": "Password expiry scam — halaman reset palsu untuk mencuri kredensial lama dan baru.",
        "risk": "TINGGI"
    },
    {
        "id": "PHISH-013",
        "category": "tax_scam",
        "pattern": "Anda memiliki tunggakan pajak yang harus segera dilunasi. Bayar sekarang untuk menghindari denda.",
        "tactic": "authority + fear + urgency",
        "description": "Scam pajak — impersonasi otoritas pajak untuk memancing pembayaran ke rekening scammer.",
        "risk": "TINGGI"
    },
    {
        "id": "PHISH-014",
        "category": "smishing_email",
        "pattern": "Paket Anda tertahan di bea cukai. Bayar biaya Rp 50.000 untuk proses pengiriman.",
        "tactic": "urgency + small_amount",
        "description": "Scam pengiriman paket — jumlah kecil untuk menurunkan kewaspadaan, tapi mencuri data kartu.",
        "risk": "TINGGI"
    },
    {
        "id": "PHISH-015",
        "category": "legitimate_transactional",
        "pattern": "Terima kasih atas pembayaran Anda. Berikut adalah bukti pembayaran untuk transaksi Anda.",
        "tactic": "informational",
        "description": "Email transaksional legitimate — konfirmasi pembayaran dari layanan resmi.",
        "risk": "RENDAH"
    },
]

# ──────────────────────────────────────────────
# Social Engineering Taxonomy
# ──────────────────────────────────────────────
SE_TAXONOMY = {
    "urgency": {
        "label": "Urgensi / Tekanan Waktu",
        "description": "Memaksa korban bertindak cepat tanpa berpikir kritis.",
        "indicators_id": [
            "segera", "sekarang juga", "dalam 24 jam", "sebelum terlambat",
            "batas waktu", "deadline", "mendesak", "darurat", "urgent",
            "jangan tunda", "waktu terbatas", "hari ini"
        ],
        "indicators_en": [
            "immediately", "right now", "within 24 hours", "before it's too late",
            "deadline", "urgent", "asap", "time-sensitive", "act now",
            "don't delay", "limited time", "expires soon", "last chance"
        ]
    },
    "fear": {
        "label": "Ketakutan / Ancaman",
        "description": "Menggunakan ancaman untuk memaksa tindakan.",
        "indicators_id": [
            "dinonaktifkan", "diblokir", "ditangguhkan", "suspend",
            "terinfeksi", "virus", "ilegal", "pelanggaran", "denda",
            "ditutup", "pencurian", "diretas", "kehilangan akses"
        ],
        "indicators_en": [
            "suspended", "blocked", "disabled", "terminated",
            "infected", "virus", "illegal", "violation", "penalty",
            "closed", "stolen", "hacked", "compromised", "locked out"
        ]
    },
    "authority": {
        "label": "Otoritas / Impersonasi",
        "description": "Menyamar sebagai figur otoritas atau institusi resmi.",
        "indicators_id": [
            "dari direksi", "manajemen", "pemerintah", "pajak",
            "kepolisian", "bank", "admin", "tim keamanan",
            "departemen IT", "verifikasi resmi"
        ],
        "indicators_en": [
            "CEO", "director", "management", "government", "IRS",
            "police", "bank", "administrator", "security team",
            "IT department", "official verification", "compliance"
        ]
    },
    "reward": {
        "label": "Hadiah / Iming-Iming",
        "description": "Menawarkan keuntungan untuk memancing tindakan.",
        "indicators_id": [
            "selamat", "menang", "hadiah", "gratis", "bonus",
            "cashback", "terpilih", "undian", "voucher", "diskon khusus"
        ],
        "indicators_en": [
            "congratulations", "winner", "prize", "free", "bonus",
            "cashback", "selected", "lottery", "voucher", "exclusive offer"
        ]
    },
    "secrecy": {
        "label": "Kerahasiaan",
        "description": "Meminta korban merahasiakan tindakan dari orang lain.",
        "indicators_id": [
            "jangan beritahu", "rahasia", "konfidensial", "pribadi",
            "hanya untuk anda", "jangan diskusikan"
        ],
        "indicators_en": [
            "don't tell", "secret", "confidential", "private",
            "for your eyes only", "do not discuss", "keep this between us"
        ]
    },
    "credential_request": {
        "label": "Permintaan Kredensial",
        "description": "Meminta data sensitif secara langsung.",
        "indicators_id": [
            "masukkan password", "verifikasi identitas", "konfirmasi data",
            "nomor kartu", "kode OTP", "PIN", "data diri",
            "nomor rekening", "upload KTP", "scan identitas"
        ],
        "indicators_en": [
            "enter password", "verify identity", "confirm details",
            "card number", "OTP code", "PIN", "personal data",
            "account number", "social security", "login credentials"
        ]
    }
}

# ──────────────────────────────────────────────
# Known Legitimate Sender Domains (Whitelist)
# ──────────────────────────────────────────────
LEGITIMATE_SENDERS = {
    # Email service providers
    "sendgrid.net", "amazonses.com", "mailchimp.com", "mailgun.org",
    "mandrillapp.com", "postmarkapp.com", "sparkpostmail.com",
    "sendpulse.com", "sendinblue.com", "mailjet.com",
    "brevo.com", "constantcontact.com", "campaign-archive.com",
    # Major platforms
    "google.com", "gmail.com", "googlemail.com",
    "microsoft.com", "outlook.com", "hotmail.com", "live.com",
    "apple.com", "icloud.com", "yahoo.com",
    "facebook.com", "facebookmail.com", "instagram.com", "meta.com",
    "twitter.com", "x.com", "linkedin.com",
    "github.com", "gitlab.com", "slack.com", "discord.com",
    # E-commerce
    "shopee.co.id", "shopee.com", "mail.shopee.co.id",
    "tokopedia.com", "ses.tokopedia.com",
    "bukalapak.com", "lazada.co.id", "blibli.com",
    "amazon.com", "ebay.com",
    # Banking (Indonesia)
    "bca.co.id", "klikbca.com",
    "bni.co.id", "bri.co.id",
    "bankmandiri.co.id",
    "danamon.co.id", "cimbniaga.co.id",
    "permatabank.com", "ocbcnisp.com",
    # Fintech (Indonesia)
    "gopay.co.id", "gojek.com", "ses.gojek.com",
    "grab.com", "ovo.id", "dana.id",
    # Cloud / SaaS
    "zoom.us", "dropbox.com", "notion.so",
    "atlassian.com", "jira.com", "trello.com",
    "salesforce.com", "hubspot.com",
    # Telco (Indonesia)
    "telkomsel.com", "indosat.com", "xl.co.id",
    # Government
    "go.id", "pajak.go.id",
}


# ──────────────────────────────────────────────
# RAG Search Engine
# ──────────────────────────────────────────────
_vectorizer = None
_kb_matrix = None
_kb_texts = None


def _init_vectorizer():
    """Lazy initialization TF-IDF vectorizer dari knowledge base."""
    global _vectorizer, _kb_matrix, _kb_texts
    if _vectorizer is not None:
        return

    _kb_texts = [entry["pattern"] for entry in PHISHING_KNOWLEDGE_BASE]
    _vectorizer = TfidfVectorizer(
        stop_words=None,
        ngram_range=(1, 2),
        max_features=5000,
        lowercase=True
    )
    _kb_matrix = _vectorizer.fit_transform(_kb_texts)


def search_similar_patterns(query_text: str, top_k: int = 3) -> list:
    """
    Cari pola phishing yang paling mirip dengan teks email.
    Returns list of dicts dengan similarity score.
    """
    _init_vectorizer()

    if not query_text or not query_text.strip():
        return []

    try:
        query_vec = _vectorizer.transform([query_text])
        similarities = cosine_similarity(query_vec, _kb_matrix)[0]

        top_indices = similarities.argsort()[-top_k:][::-1]

        results = []
        for idx in top_indices:
            sim = float(similarities[idx])
            if sim > 0.05:
                entry = PHISHING_KNOWLEDGE_BASE[idx].copy()
                entry["similarity"] = round(sim, 4)
                results.append(entry)

        return results
    except Exception:
        return []


def detect_social_engineering(text: str) -> list:
    """
    Deteksi taktik social engineering dalam teks email.
    Returns list of detected tactics dengan matched keywords.
    """
    if not text:
        return []

    text_lower = text.lower()
    detected = []

    for tactic_key, tactic_info in SE_TAXONOMY.items():
        matched_words = []

        for word in tactic_info["indicators_id"]:
            if word.lower() in text_lower:
                matched_words.append(word)

        for word in tactic_info["indicators_en"]:
            if word.lower() in text_lower:
                matched_words.append(word)

        if matched_words:
            detected.append({
                "tactic": tactic_key,
                "label": tactic_info["label"],
                "description": tactic_info["description"],
                "matched_keywords": list(set(matched_words)),
                "match_count": len(set(matched_words)),
            })

    detected.sort(key=lambda x: x["match_count"], reverse=True)
    return detected


def is_known_legitimate_sender(domain: str) -> bool:
    """Cek apakah domain pengirim ada di whitelist."""
    if not domain:
        return False
    domain = domain.lower().strip()
    if domain in LEGITIMATE_SENDERS:
        return True
    for legit in LEGITIMATE_SENDERS:
        if domain.endswith(f".{legit}"):
            return True
    return False


def build_rag_context(email_text: str, spoof_analysis: dict = None) -> dict:
    """
    Build RAG context lengkap untuk augmentasi prompt LLM.
    Returns dict dengan similar_patterns, se_tactics, dan is_whitelisted.
    """
    similar = search_similar_patterns(email_text, top_k=3)
    se_tactics = detect_social_engineering(email_text)

    is_whitelisted = False
    if spoof_analysis:
        from_domain = spoof_analysis.get("from_domain", "")
        # Hanya cek from_domain untuk whitelist (bukan return_domain)
        # Return-path bisa saja gmail/yahoo di BEC attack
        is_whitelisted = is_known_legitimate_sender(from_domain)

    return {
        "similar_patterns": similar,
        "se_tactics": se_tactics,
        "is_whitelisted": is_whitelisted,
        "se_tactic_count": len(se_tactics),
        "highest_similarity": similar[0]["similarity"] if similar else 0.0,
        "highest_match_category": similar[0]["category"] if similar else "none",
    }
