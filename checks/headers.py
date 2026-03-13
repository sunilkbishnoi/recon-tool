def check_headers(response):
    findings = []
    headers = response.headers

    security_headers = {
        "strict-transport-security": ("CRITICAL", "Missing HSTS header — vulnerable to SSL stripping"),
        "content-security-policy": ("WARN", "Missing Content-Security-Policy header"),
        "x-frame-options": ("WARN", "Missing X-Frame-Options — clickjacking risk"),
        "x-content-type-options": ("INFO", "Missing X-Content-Type-Options header"),
        "referrer-policy": ("INFO", "Missing Referrer-Policy header"),
        "permissions-policy": ("INFO", "Missing Permissions-Policy header"),
    }

    for header, (severity, message) in security_headers.items():
        if header not in headers:
            findings.append((severity, message))

    # Info disclosure
    if "server" in headers:
        findings.append(("INFO", f"Server header discloses: {headers['server']}"))
    if "x-powered-by" in headers:
        findings.append(("WARN", f"X-Powered-By discloses tech stack: {headers['x-powered-by']}"))
    if "x-aspnet-version" in headers:
        findings.append(("WARN", f"X-AspNet-Version discloses version: {headers['x-aspnet-version']}"))

    return findings
