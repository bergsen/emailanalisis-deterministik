"""
domain_reputation.py v4.0 (OSINT Enhanced)
===========================================
- Integrasi AbuseIPDB API, URLScan.io API, Shodan InternetDB
- Detailed Error Handling (Quota Exceeded, Invalid Key, Timeout)
- RDAP Fallback untuk Umur Domain
- Filter domain tidak valid
"""

import os
import socket
from datetime import datetime
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests
import whois

def _extract_domain(url: str) -> str:
    url = url.strip()
    if "://" not in url:
        url = "http://" + url
    domain = urlparse(url).netloc.split(":")[0]
    return domain.strip("?=/&")

def _safe_date(val) -> str | None:
    if val is None: return None
    if isinstance(val, list): val = val[0]
    if isinstance(val, datetime): return val.strftime("%Y-%m-%d")
    return str(val)

def _check_virustotal(url: str) -> dict:
    api_key = os.environ.get("VT_API_KEY")
    if not api_key: return {"vt_error": "API Key tidak tersedia di .env"}
    try:
        domain = _extract_domain(url)
        headers = {"x-apikey": api_key}
        resp = requests.get(f"https://www.virustotal.com/api/v3/domains/{domain}", headers=headers, timeout=8)
        if resp.status_code == 200:
            stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            total = sum(stats.values()) or 1
            return {
                "virustotal_positives": malicious,
                "virustotal_total": total,
                "virustotal_ratio": round(malicious / total * 100, 1),
                "virustotal_checked": True,
            }
        elif resp.status_code in (401, 403): return {"vt_error": "API Key Invalid / Unauthorized"}
        elif resp.status_code == 429: return {"vt_error": "Limit API Tercapai (Quota Exceeded)"}
        else: return {"vt_error": f"Error HTTP {resp.status_code}"}
    except Exception as e: return {"vt_error": "Koneksi Timeout / Gagal"}

def _check_abuseipdb(ip: str) -> dict:
    api_key = os.environ.get("ABUSEIPDB_API_KEY")
    if not api_key: return {"abuseipdb_error": "API Key tidak tersedia di .env"}
    if not ip or ip in ("Tidak Ditemukan", "N/A", ""): return {"abuseipdb_error": "IP Server tidak valid/ditemukan"}
    try:
        headers = {"Key": api_key, "Accept": "application/json"}
        params = {"ipAddress": ip, "maxAgeInDays": 90}
        resp = requests.get("https://api.abuseipdb.com/api/v2/check", headers=headers, params=params, timeout=8)
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            return {
                "abuseipdb_score": data.get("abuseConfidenceScore", 0),
                "abuseipdb_reports": data.get("totalReports", 0),
                "abuseipdb_isp": data.get("isp", "-"),
                "abuseipdb_is_tor": data.get("isTor", False),
                "abuseipdb_checked": True,
            }
        elif resp.status_code in (401, 403): return {"abuseipdb_error": "API Key Invalid / Unauthorized"}
        elif resp.status_code == 429: return {"abuseipdb_error": "Limit API Tercapai (Quota Exceeded)"}
        else: return {"abuseipdb_error": f"Error HTTP {resp.status_code}"}
    except Exception: return {"abuseipdb_error": "Koneksi Timeout / Gagal"}

def _check_urlscan(url: str) -> dict:
    api_key = os.environ.get("URLSCAN_API_KEY")
    if not api_key: return {"urlscan_error": "API Key tidak tersedia di .env"}
    try:
        domain = _extract_domain(url)
        headers = {"API-Key": api_key}
        params = {"q": f"domain:{domain}", "size": 3}
        resp = requests.get("https://urlscan.io/api/v1/search/", headers=headers, params=params, timeout=8)
        if resp.status_code == 200:
            results = resp.json().get("results", [])
            malicious_count = 0
            verdicts = []
            for r in results[:3]:
                verdict = r.get("verdicts", {}).get("overall", {})
                if verdict.get("malicious", False): malicious_count += 1
                verdicts.append({
                    "scan_id": r.get("_id", ""),
                    "score": verdict.get("score", 0),
                    "malicious": verdict.get("malicious", False)
                })
            return {
                "urlscan_checked": True,
                "urlscan_results": verdicts,
                "urlscan_malicious_count": malicious_count,
                "urlscan_is_malicious": malicious_count > 0,
            }
        elif resp.status_code in (401, 403): return {"urlscan_error": "API Key Invalid"}
        elif resp.status_code == 429: return {"urlscan_error": "Limit API Tercapai"}
        else: return {"urlscan_error": f"Error HTTP {resp.status_code}"}
    except Exception: return {"urlscan_error": "Koneksi Timeout / Gagal"}

def _check_shodan_internetdb(ip: str) -> dict:
    if not ip or ip in ("Tidak Ditemukan", "N/A", ""): return {"shodan_error": "IP Server tidak ditemukan"}
    try:
        resp = requests.get(f"https://internetdb.shodan.io/{ip}", timeout=5)
        if resp.status_code == 200:
            return {"shodan_checked": True, "shodan_vulns": resp.json().get("vulns", [])}
        elif resp.status_code == 404: return {"shodan_error": "Belum ada data di Shodan"}
        else: return {"shodan_error": f"Error HTTP {resp.status_code}"}
    except Exception: return {"shodan_error": "Koneksi Timeout / Gagal"}

def get_domain_info(url: str) -> dict:
    domain = _extract_domain(url)
    info = {
        "domain": domain, "url_source": url,
        "ip_address": "Tidak Ditemukan", "country": "-", "city": "-", "isp": "-",
        "registrar": "-", "creation_date": "-", "domain_age": "-", "whois_status": "-"
    }

    # Cek apakah domain valid (memiliki titik '.')
    if "." not in domain:
        info["whois_status"] = "Format Domain Tidak Valid (Bukan Domain Sungguhan)"
        info["vt_error"] = "Domain Tidak Valid"
        info["urlscan_error"] = "Domain Tidak Valid"
        return info

 # 1. WHOIS Utama (Port 43)
    try:
        w = whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list): 
            creation = creation[0]
        age = (datetime.now() - creation).days if isinstance(creation, datetime) else None
        info["registrar"] = w.registrar or "-"
        if age is not None:
            info["creation_date"] = _safe_date(creation) or "-"
            info["domain_age"] = age
            info["whois_status"] = "Sukses (WHOIS)"
    except Exception:
        info["whois_status"] = "Gagal (WHOIS Port 43)"

    # 2. FALLBACK 1: NetworkCalc API (HTTP 443 - Sangat Stabil)
    if info["domain_age"] == "-":
        try:
            nc_resp = requests.get(f"https://networkcalc.com/api/dns/whois/{domain}", timeout=8)
            if nc_resp.status_code == 200:
                nc_data = nc_resp.json()
                if nc_data.get("status") == "OK" and nc_data.get("whois"):
                    creation_str = nc_data["whois"].get("creation_date")
                    if creation_str:
                        # Potong string tanggal untuk mengambil format YYYY-MM-DD
                        c_date = str(creation_str)[:10]
                        c_datetime = datetime.strptime(c_date, "%Y-%m-%d")
                        info["creation_date"] = c_date
                        info["domain_age"] = (datetime.now() - c_datetime).days
                        info["whois_status"] = "Sukses (API Alternatif)"
                        info["registrar"] = nc_data["whois"].get("registrar", "-")
        except Exception:
            pass

    # 3. FALLBACK 2: RDAP API (HTTP 443)
    if info["domain_age"] == "-":
        try:
            rdap = requests.get(f"https://rdap.org/domain/{domain}", timeout=5)
            if rdap.status_code == 200:
                for evt in rdap.json().get("events", []):
                    if evt.get("eventAction") == "registration":
                        c_date = evt.get("eventDate")[:10]
                        info["creation_date"] = c_date
                        info["domain_age"] = (datetime.now() - datetime.strptime(c_date, "%Y-%m-%d")).days
                        info["whois_status"] = "Sukses (RDAP HTTPS)"
                        break
        except Exception:
            pass

    # Jika semua jalur di atas gagal
    if info["domain_age"] == "-":
        info["whois_status"] = "Gagal Ditarik (Domain Privasi / TLD Tidak Didukung)"

    # Geo IP
    try:
        ip = socket.gethostbyname(domain)
        info["ip_address"] = ip
        geo = requests.get(f"http://ip-api.com/json/{ip}", timeout=5).json()
        if geo.get("status") == "success":
            info["country"] = geo.get("country", "-")
            info["city"] = geo.get("city", "-")
            info["isp"] = geo.get("isp", "-")
    except Exception: pass

    # APIs
    info.update(_check_virustotal(url))
    info.update(_check_abuseipdb(info.get("ip_address", "")))
    info.update(_check_urlscan(url))
    info.update(_check_shodan_internetdb(info.get("ip_address", "")))

    return info

def get_all_domain_info(urls: list, max_domains: int = 5) -> dict:
    if not urls: return {"all_results": [], "primary": {}, "total_vt_positives": 0, "max_vt_positives": 0, "has_abuseipdb_hit": False, "max_abuseipdb_score": 0, "has_urlscan_malicious": False}

    seen_domains = set()
    unique_urls = []
    for url in urls:
        domain = _extract_domain(url)
        if domain not in seen_domains:
            seen_domains.add(domain)
            unique_urls.append(url)

    results = []
    with ThreadPoolExecutor(max_workers=min(len(unique_urls[:max_domains]), 5)) as ex:
        futures = {ex.submit(get_domain_info, url): url for url in unique_urls[:max_domains]}
        for fut in as_completed(futures):
            try: results.append(fut.result())
            except Exception: results.append({"domain": _extract_domain(futures[fut]), "error": True})

    primary = {}
    max_vt = total_vt = max_abuse = 0
    has_abuse_hit = has_urlscan_malicious = False

    for info in results:
        vt = info.get("virustotal_positives", 0) or 0
        total_vt += vt
        if vt > max_vt: max_vt, primary = vt, info
        elif not primary: primary = info

        abuse_score = info.get("abuseipdb_score", 0) or 0
        if abuse_score > max_abuse: max_abuse = abuse_score
        if info.get("abuseipdb_reports", 0) > 0: has_abuse_hit = True
        if info.get("urlscan_is_malicious", False): has_urlscan_malicious = True

    return {
        "all_results": results, "primary": primary, "total_vt_positives": total_vt, "max_vt_positives": max_vt,
        "has_abuseipdb_hit": has_abuse_hit, "max_abuseipdb_score": max_abuse, "has_urlscan_malicious": has_urlscan_malicious,
    }