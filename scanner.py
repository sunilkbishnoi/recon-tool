import httpx
from urllib.parse import urlparse
from checks.headers import check_headers
from checks.cookies import check_cookies
from checks.cors import check_cors
from checks.tls import check_tls


def scan(url: str):
    results = {
        "url": url,
        "findings": [],
        "redirect_chain": [],
        "status_code": None,
    }

    parsed = urlparse(url)
    hostname = parsed.hostname

    # --- TLS Check ---
    if parsed.scheme == "https":
        tls_findings = check_tls(hostname)
        results["findings"].extend(tls_findings)

    # --- HTTP Request ---
    try:
        response = httpx.get(url, timeout=15, follow_redirects=True)
        results["status_code"] = response.status_code

        # Capture redirect chain
        for r in response.history:
            results["redirect_chain"].append({
                "url": str(r.url),
                "status": r.status_code
            })
        results["redirect_chain"].append({
            "url": str(response.url),
            "status": response.status_code
        })

        # --- Header Checks ---
        header_findings = check_headers(response)
        results["findings"].extend(header_findings)

        # --- Cookie Checks ---
        cookie_findings = check_cookies(response)
        results["findings"].extend(cookie_findings)

    except httpx.RequestError as e:
        results["findings"].append(("CRITICAL", f"Failed to connect: {e}"))
        return results

    # --- CORS Check ---
    cors_findings = check_cors(url)
    results["findings"].extend(cors_findings)

    return results
