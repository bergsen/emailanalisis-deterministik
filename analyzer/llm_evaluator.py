"""
llm_evaluator.py v3.0 — LLM Evaluator dengan RAG
==================================================
Perbaikan v3:
- Integrasi RAG context (similar patterns, SE tactics, whitelist)
- Content analysis results dalam prompt
- Attachment analysis results dalam prompt
- Error handling yang aman (tidak expose detail internal)
- Structured prompt dengan grounding data
"""

import os
import json
import re
import google.generativeai as genai


def generate_narrative(score_result: dict,
                       spoof_analysis: dict,
                       url_analysis: list,
                       domain_info: dict,
                       rag_context: dict = None,
                       content_analysis: dict = None,
                       attachment_analysis: dict = None) -> dict:

    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        return _fallback_narrative("API Key Gemini tidak ditemukan.")

    try:
        genai.configure(api_key=api_key)

        model = genai.GenerativeModel(
            "gemini-3.1-flash-lite-preview",
            generation_config={"response_mime_type": "application/json"}
        )

        # ── Build context ──
        active_flags = [
            f"{f['category']} | {f['label']} (+{f['weight']})"
            for f in score_result.get("all_flags", [])
        ]

        breakdown = score_result.get("breakdown", {})
        breakdown_summary = {
            k: f"{v['score']}/{v['max']}" for k, v in breakdown.items()
        }

        # Primary domain info
        primary_domain = domain_info.get("primary", domain_info)

        context = {
            "skor_total": score_result["total_score"],
            "status": score_result["status"],
            "breakdown_skor": breakdown_summary,
            "flag_aktif": active_flags,
            "domain_pengirim": spoof_analysis.get("from_domain", "-"),
            "domain_return_path": spoof_analysis.get("return_domain", "-"),
            "reply_to_mismatch": spoof_analysis.get("reply_to_mismatch", False),
            "reply_to_domain": spoof_analysis.get("reply_to_domain", ""),
            "suspicious_hops": len(spoof_analysis.get("suspicious_hops", [])),
            "domain_reputasi": {
                "umur_hari": primary_domain.get("domain_age", "-"),
                "registrar": primary_domain.get("registrar", "-"),
                "isp": primary_domain.get("isp", "-"),
                "country": primary_domain.get("country", "-"),
                "virustotal": primary_domain.get("virustotal_positives", 0),
                "abuseipdb_score": primary_domain.get("abuseipdb_score", 0),
                "abuseipdb_reports": primary_domain.get("abuseipdb_reports", 0),
            },
            "url_berisiko": [
                {
                    "url": u.get("url", "")[:100],
                    "risiko": u.get("risk_level", "-"),
                    "ekstensi_berbahaya": u.get("dangerous_extension", "-"),
                    "brand_ditiru": u.get("impersonated_brand", "-"),
                }
                for u in url_analysis if u.get("risk_level") in ("TINGGI", "SEDANG")
            ][:5]
        }

        # ── RAG Context (baru v3) ──
        rag_section = ""
        if rag_context:
            similar = rag_context.get("similar_patterns", [])
            se_tactics = rag_context.get("se_tactics", [])
            is_whitelisted = rag_context.get("is_whitelisted", False)

            if similar:
                rag_section += "\n\nPOLA PHISHING SERUPA DARI DATABASE:\n"
                for i, p in enumerate(similar[:3], 1):
                    rag_section += (
                        f"{i}. [{p.get('category', '-')}] "
                        f"Kemiripan: {p.get('similarity', 0):.0%} — "
                        f"{p.get('description', '-')}\n"
                        f"   Taktik: {p.get('tactic', '-')}\n"
                    )

            if se_tactics:
                rag_section += "\nTAKTIK SOCIAL ENGINEERING TERDETEKSI:\n"
                for t in se_tactics[:4]:
                    keywords = ", ".join(t.get("matched_keywords", [])[:5])
                    rag_section += (
                        f"- {t.get('label', '-')}: "
                        f"{t.get('description', '-')} "
                        f"(kata kunci: {keywords})\n"
                    )

            if is_whitelisted:
                rag_section += (
                    "\nCATATAN: Domain pengirim termasuk dalam WHITELIST "
                    "layanan email resmi (SendGrid, Amazon SES, dll). "
                    "Domain mismatch mungkin sah karena delegasi pihak ketiga.\n"
                )

        # ── Content Analysis (baru v3) ──
        content_section = ""
        if content_analysis:
            indicators = []
            if content_analysis.get("urgency", {}).get("detected"):
                matches = ", ".join(content_analysis["urgency"].get("matches", [])[:3])
                indicators.append(f"Urgency/tekanan: {matches}")
            if content_analysis.get("credential_request", {}).get("detected"):
                matches = ", ".join(content_analysis["credential_request"].get("matches", [])[:3])
                indicators.append(f"Permintaan kredensial: {matches}")
            if content_analysis.get("fear", {}).get("detected"):
                matches = ", ".join(content_analysis["fear"].get("matches", [])[:3])
                indicators.append(f"Ketakutan/Ancaman: {matches}")
            if content_analysis.get("authority", {}).get("detected"):
                matches = ", ".join(content_analysis["authority"].get("matches", [])[:3])
                indicators.append(f"Otoritas/Impersonasi: {matches}")
            if content_analysis.get("reward", {}).get("detected"):
                matches = ", ".join(content_analysis["reward"].get("matches", [])[:3])
                indicators.append(f"Iming-iming hadiah: {matches}")
            if content_analysis.get("secrecy", {}).get("detected"):
                matches = ", ".join(content_analysis["secrecy"].get("matches", [])[:3])
                indicators.append(f"Kerahasiaan: {matches}")
            if content_analysis.get("link_text_mismatch", {}).get("detected"):
                indicators.append("Link-text mismatch terdeteksi")

            if indicators:
                content_section = "\nANALISIS KONTEN BODY:\n"
                content_section += "\n".join(f"- {ind}" for ind in indicators)
                content_section += f"\nRisiko konten: {content_analysis.get('risk_summary', '-')}\n"

        # ── Attachment Analysis (baru v3) ──
        attachment_section = ""
        if attachment_analysis and attachment_analysis.get("total_count", 0) > 0:
            att = attachment_analysis
            attachment_section = f"\nANALISIS ATTACHMENT ({att['total_count']} file):\n"
            for a in att.get("attachments", [])[:5]:
                reasons = ", ".join(a.get("risk_reasons", []))
                attachment_section += (
                    f"- {a.get('filename', '-')} "
                    f"({a.get('size_display', '-')}) "
                    f"[{a.get('risk_level', '-')}]"
                    f"{' — ' + reasons if reasons else ''}\n"
                )

        # ── Prompt ──
        prompt = f"""
Anda adalah Analis Keamanan Siber senior.
Data forensik email berikut SUDAH dievaluasi secara otomatis dengan sistem scoring deterministik.

KONTEKS HASIL SCORING:
{json.dumps(context, ensure_ascii=False, indent=2)}
{rag_section}
{content_section}
{attachment_section}

TUGAS ANDA:
Berdasarkan SEMUA data di atas (scoring + RAG + konten + attachment), hasilkan narasi penjelasan.
JANGAN menghitung ulang atau mengubah skor — skor sudah final.

ATURAN OUTPUT:
1. "saran": Berikan penjelasan paragraf ringkas untuk orang awam.
   Mulai dengan tindakan (contoh: "Segera hapus email ini..." atau "Email ini aman...").
   Jika status "AMAN", nyatakan bahwa email ini sah/aman. Jelaskan bahwa tautan pelacakan
   dan pihak ketiga adalah hal wajar dalam email marketing/sistem cloud. Cek temuan VirusTotal
   dan AbuseIPDB, lalu tetap berikan saran berhati-hati.
   Jika "MENCURIGAKAN" atau "BERBAHAYA", berikan peringatan keras dan sarankan tindakan pencegahan.
   Sebutkan risiko spesifik jika ada (pencurian data, malware, social engineering, dsb).
   Jika ada pola phishing serupa dari database, sebutkan kategori serangannya.
   Jika ada taktik social engineering terdeteksi, jelaskan teknik manipulasi yang digunakan.

2. "rincian": Array 4 string. Masing-masing TEPAT satu kalimat analitis.
   - rincian[0]: Temuan autentikasi (SPF/DKIM/DMARC/mismatch/Reply-To/Received chain)
   - rincian[1]: Temuan URL & file (encoding, punycode, ekstensi, brand, attachment)
   - rincian[2]: Temuan reputasi domain (VirusTotal, AbuseIPDB) + pola social engineering
   - rincian[3]: Temuan arah redirect URL + analisis konten body email

Output HARUS berupa JSON:
{{
  "saran": "...",
  "rincian": ["...", "...", "...", "..."]
}}
"""

        response = model.generate_content(prompt)
        text = response.text.strip()

        match = re.search(r'\{.*\}', text, re.DOTALL)
        if match:
            text = match.group(0)

        parsed = json.loads(text)
        return {
            "saran": parsed.get("saran", "Tidak ada saran."),
            "rincian": parsed.get("rincian", []),
        }

    except json.JSONDecodeError:
        return _fallback_narrative("Format respons AI tidak valid.")
    except Exception:
        return _fallback_narrative("Gagal menghubungi layanan AI.")


def _fallback_narrative(pesan_error: str) -> dict:
    return {
        "saran": pesan_error,
        "rincian": [
            "Sistem AI sedang offline. Gunakan data teknis di bawah untuk analisis manual.",
            "Periksa kolom SPF/DKIM/DMARC pada tabel Spoofing.",
            "Periksa kolom risiko pada tabel URL Analyzer.",
            "Periksa tujuan akhir URL pada tabel redirect."
        ],
    }
