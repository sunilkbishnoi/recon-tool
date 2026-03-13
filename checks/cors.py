import httpx

def check_cors(url):
    findings = []
    try:
        headers = {"Origin": "https://evil.com"}
        r = httpx.get(url, headers=headers, timeout=10, follow_redirects=True)

        acao = r.headers.get("access-control-allow-origin", "")
        acac = r.headers.get("access-control-allow-credentials", "")

        if acao == "*":
            findings.append(("WARN", "CORS allows wildcard origin (*)"))
        elif acao == "https://evil.com":
            if acac.lower() == "true":
                findings.append(("CRITICAL", "CORS reflects arbitrary origin AND allows credentials — high severity misconfiguration"))
            else:
                findings.append(("WARN", "CORS reflects arbitrary origin — potential data exposure"))
        elif acao:
            findings.append(("INFO", f"CORS allowed origin: {acao}"))

    except Exception as e:
        findings.append(("INFO", f"CORS check failed: {e}"))

    return findings
