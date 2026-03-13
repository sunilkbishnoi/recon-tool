def check_cookies(response):
    findings = []
    raw_cookies = response.headers.get_list("set-cookie") if hasattr(response.headers, "get_list") else []

    # httpx stores multiple set-cookie headers differently
    all_set_cookie = []
    for key, value in response.headers.multi_items():
        if key.lower() == "set-cookie":
            all_set_cookie.append(value)

    if not all_set_cookie:
        return findings

    for cookie in all_set_cookie:
        cookie_lower = cookie.lower()
        cookie_name = cookie.split("=")[0].strip()

        if "httponly" not in cookie_lower:
            findings.append(("WARN", f"Cookie '{cookie_name}' missing HttpOnly flag — XSS risk"))
        if "secure" not in cookie_lower:
            findings.append(("WARN", f"Cookie '{cookie_name}' missing Secure flag — sent over HTTP"))
        if "samesite" not in cookie_lower:
            findings.append(("INFO", f"Cookie '{cookie_name}' missing SameSite attribute — CSRF risk"))

    return findings
