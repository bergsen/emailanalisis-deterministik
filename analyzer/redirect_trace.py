"""
redirect_trace.py v3.0
=======================
Perbaikan v3:
- Trace SEMUA URL (bukan hanya URL pertama)
- SSL verification dengan fallback (bukan disabled)
- Timeout yang lebih baik
- Deteksi redirect chain yang terlalu panjang
"""

import requests
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import warnings

warnings.filterwarnings("ignore", message="Unverified HTTPS request")

_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    )
}

MAX_REDIRECT_CHAIN = 15


def _get_netloc(url: str) -> str:
    try:
        return urlparse(url).netloc
    except Exception:
        return ""


def trace_redirect(url: str) -> list:
    """
    Lacak seluruh rantai redirect dari URL awal.
    Coba dengan SSL verification terlebih dahulu, fallback tanpa verify.
    """
    chain = []

    for verify_ssl in (True, False):
        try:
            response = requests.get(
                url,
                allow_redirects=True,
                timeout=8,
                headers=_HEADERS,
                verify=verify_ssl,
                stream=True,
            )

            all_responses = list(response.history) + [response]
            prev_domain = None

            for r in all_responses[:MAX_REDIRECT_CHAIN]:
                current_domain = _get_netloc(r.url)
                cross = bool(
                    prev_domain and current_domain
                    and prev_domain != current_domain
                )
                chain.append({
                    "url": r.url,
                    "status": r.status_code,
                    "cross_domain": cross,
                    "ssl_verified": verify_ssl,
                })
                prev_domain = current_domain

            if len(all_responses) > MAX_REDIRECT_CHAIN:
                chain.append({
                    "url": "... (chain terlalu panjang, dipotong)",
                    "status": "Truncated",
                    "cross_domain": False,
                    "ssl_verified": verify_ssl,
                })

            response.close()
            return chain

        except requests.exceptions.SSLError:
            if verify_ssl:
                continue
            chain.append({
                "url": url, "status": "SSL Error",
                "cross_domain": False, "ssl_verified": False,
            })
        except requests.exceptions.ConnectionError:
            chain.append({
                "url": url, "status": "Error/Unreachable",
                "cross_domain": False, "ssl_verified": verify_ssl,
            })
        except requests.exceptions.Timeout:
            chain.append({
                "url": url, "status": "Timeout",
                "cross_domain": False, "ssl_verified": verify_ssl,
            })
        except requests.exceptions.RequestException as e:
            chain.append({
                "url": url,
                "status": f"Error: {type(e).__name__}",
                "cross_domain": False, "ssl_verified": verify_ssl,
            })
        break

    return chain


def trace_all_redirects(urls: list, max_urls: int = 5) -> list:
    """
    Trace redirect untuk SEMUA URL (hingga max_urls).
    Returns list of dicts dengan url_source dan chain.
    """
    if not urls:
        return []

    urls_to_trace = urls[:max_urls]
    all_results = []

    with ThreadPoolExecutor(max_workers=min(len(urls_to_trace), 3)) as ex:
        futures = {ex.submit(trace_redirect, url): url for url in urls_to_trace}
        for fut in as_completed(futures):
            source_url = futures[fut]
            try:
                chain = fut.result()
            except Exception:
                chain = [{
                    "url": source_url,
                    "status": "Error",
                    "cross_domain": False,
                    "ssl_verified": False,
                }]
            all_results.append({
                "source_url": source_url,
                "chain": chain,
                "has_cross_domain": any(h.get("cross_domain") for h in chain),
                "has_error": any(
                    isinstance(h.get("status"), str) for h in chain
                ),
            })

    return all_results
