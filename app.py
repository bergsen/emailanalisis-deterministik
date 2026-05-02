import re
import os
import html as html_lib

from flask import Flask, render_template, request
from dotenv import load_dotenv
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

load_dotenv()

from analyzer.url_analyzer import analyze_urls
from analyzer.redirect_trace import trace_all_redirects
from analyzer.domain_reputation import get_all_domain_info
from analyzer.spoof_analyzer import analyze_headers
from analyzer.scoring_engine import calculate_score
from analyzer.llm_evaluator import generate_narrative
from analyzer.content_analyzer import analyze_content
from analyzer.attachment_analyzer import analyze_attachments
from analyzer.rag_engine import build_rag_context

# ──────────────────────────────────────────────
# App Configuration
# ──────────────────────────────────────────────
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB max upload
app.config["SECRET_KEY"] = os.environ.get("APP_SECRET_KEY", os.urandom(32).hex())

# Rate limiting
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["60 per hour", "10 per minute"],
    storage_uri="memory://",
)

# ──────────────────────────────────────────────
# URL Regex — diperluas untuk menangkap lebih banyak format
# ──────────────────────────────────────────────
URL_REGEX = re.compile(
    r'https?://[^\s<>"\')\]]+|'          # Standard http(s) URLs
    r'www\.[^\s<>"\')\]]+|'              # www. URLs
    r'data:[^\s<>"\']+|'                  # data: URIs
    r'javascript:[^\s<>"\']+',            # javascript: URIs
    re.IGNORECASE
)


def extract_urls(text: str) -> list:
    """Extract unique URLs from text."""
    return list(dict.fromkeys(URL_REGEX.findall(text)))


def _sanitize_text(text: str) -> str:
    """Sanitize input text untuk mencegah XSS."""
    return html_lib.escape(text)


# ──────────────────────────────────────────────
# Routes
# ──────────────────────────────────────────────
@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
@limiter.limit("5 per minute")
def analyze():
    email_text = ""
    file_name = "Teks Input Manual"

    # ── 1. Input Handling ──
    if 'email_file' in request.files and request.files['email_file'].filename:
        file = request.files['email_file']
        filename_raw = file.filename.lower()
        file_name = file.filename

        if filename_raw.endswith('.pdf'):
            try:
                from pypdf import PdfReader
                reader = PdfReader(file)
                for page in reader.pages:
                    extracted = page.extract_text()
                    if extracted:
                        email_text += extracted + "\n"
            except Exception:
                return "Gagal membaca file PDF.", 400
        else:
            email_text = file.read().decode('utf-8', errors='ignore')
    else:
        email_text = request.form.get("email_text", "")

    if not email_text.strip():
        return "Tidak ada input email yang ditemukan.", 400

    # Batas ukuran teks
    if len(email_text) > 500_000:
        email_text = email_text[:500_000]

    # ── 2. Preview (sanitized) ──
    preview_raw = email_text[:2500]
    preview_snippet = _sanitize_text(preview_raw)
    if len(email_text) > 2500:
        preview_snippet += "\n\n[... Teks dipotong karena terlalu panjang ...]"

    email_preview = {"full_snippet": preview_snippet}
    file_info = {"name": _sanitize_text(file_name)}

    # ── 3. Analisis Komponen ──
    spoof_analysis = analyze_headers(email_text)
    urls = extract_urls(email_text)
    url_analysis = analyze_urls(urls)

    # Redirect trace SEMUA URL (bukan hanya urls[0])
    redirect_results = trace_all_redirects(urls, max_urls=5) if urls else []

    # Domain reputation SEMUA domain (bukan hanya "best")
    domain_info = get_all_domain_info(urls, max_domains=5) if urls else {
        "all_results": [], "primary": {},
        "total_vt_positives": 0, "max_vt_positives": 0,
        "has_abuseipdb_hit": False, "max_abuseipdb_score": 0,
        "has_urlscan_malicious": False,
    }

    # Content analysis (baru v3)
    content_analysis = analyze_content(email_text)

    # Attachment analysis (baru v3)
    attachment_analysis = analyze_attachments(email_text)

    # RAG context (baru v3)
    rag_context = build_rag_context(email_text, spoof_analysis)

    # ── 4. Scoring Deterministik ──
    # Flatten redirect chain untuk backward compat di template
    flat_redirect_chain = []
    for rr in redirect_results:
        flat_redirect_chain.extend(rr.get("chain", []))

    score_result = calculate_score(
        spoof_analysis=spoof_analysis,
        url_analysis=url_analysis,
        domain_info=domain_info,
        redirect_results=redirect_results,
        attachment_analysis=attachment_analysis,
        rag_context=rag_context,
        content_analysis=content_analysis,
    )

    # ── 5. Narasi LLM dengan RAG ──
    narrative = generate_narrative(
        score_result=score_result,
        spoof_analysis=spoof_analysis,
        url_analysis=url_analysis,
        domain_info=domain_info,
        rag_context=rag_context,
        content_analysis=content_analysis,
        attachment_analysis=attachment_analysis,
    )

    risk_details = {
        "score": score_result["total_score"],
        "raw_score": score_result.get("raw_score", score_result["total_score"]),
        "bonus": score_result.get("bonus", 0),
        "status": score_result["status"],
        "warna": score_result["warna"],
        "saran": narrative["saran"],
        "rincian": narrative["rincian"],
        "breakdown": score_result["breakdown"],
        "all_flags": score_result["all_flags"],
    }

    # Primary domain untuk backward compat di template
    primary_domain = domain_info.get("primary", {})

    return render_template(
        "result.html",
        urls=urls,
        url_analysis=url_analysis,
        redirect_chain=flat_redirect_chain,
        redirect_results=redirect_results,
        domain_info=primary_domain,
        all_domain_info=domain_info.get("all_results", []),
        spoof_analysis=spoof_analysis,
        risk_details=risk_details,
        email_preview=email_preview,
        file_info=file_info,
        content_analysis=content_analysis,
        attachment_analysis=attachment_analysis,
        rag_context=rag_context,
    )


# ──────────────────────────────────────────────
# Error Handlers
# ──────────────────────────────────────────────
@app.errorhandler(413)
def too_large(e):
    return "File terlalu besar. Maksimum 10 MB.", 413


@app.errorhandler(429)
def rate_limit_exceeded(e):
    return "Terlalu banyak permintaan. Silakan coba lagi nanti.", 429


@app.errorhandler(500)
def internal_error(e):
    return "Terjadi kesalahan internal. Silakan coba lagi.", 500


if __name__ == "__main__":
    app.run(debug=False, host="0.0.0.0", port=5000)