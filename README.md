# 🔍 HTTP Recon & Anomaly Fingerprinter

> A real-world cybersecurity tool built by a cybersecurity student.  
> Scans websites for security misconfigurations, header issues, TLS problems, and CORS vulnerabilities.

---

## 📖 About

Most recon tools are noisy and fire hundreds of requests. This tool is **passive-first, fast, and clean** — it gives you a color-coded terminal report with severity levels so you know exactly what to fix first.

Built for:
- 🐛 Bug bounty recon
- 🔐 Personal/client security assessments
- 📚 Learning what HTTP security headers actually do

---

## 🛡️ What It Checks

| Check | What It Detects |
|-------|----------------|
| **HTTP Headers** | Missing HSTS, CSP, X-Frame-Options, X-Content-Type-Options |
| **Info Disclosure** | Server version, X-Powered-By, X-AspNet-Version leaks |
| **Cookies** | Missing HttpOnly, Secure, SameSite flags |
| **CORS** | Wildcard origin, reflected origin with credentials |
| **TLS/SSL** | Certificate expiry, invalid/self-signed certs |
| **Redirect Chain** | Logs every redirect hop and final destination |

---

## 📁 Project Structure

```
recon-tool/
├── main.py          ← CLI entry point
├── scanner.py       ← Core scanning logic
├── reporter.py      ← Color-coded terminal output
├── requirements.txt ← Python dependencies
└── checks/
    ├── __init__.py
    ├── headers.py   ← HTTP header analysis
    ├── cookies.py   ← Cookie flag checks
    ├── cors.py      ← CORS misconfiguration checks
    └── tls.py       ← TLS/SSL certificate checks
```

---

## ⚙️ Installation

**Step 1 — Install Python**  
Download from [python.org](https://python.org). During install, check ✅ **"Add Python to PATH"**

**Step 2 — Install dependencies**

```bash
# Windows
py -m pip install httpx dnspython rich typer

# Mac / Linux
python -m pip install httpx dnspython rich typer
```

---

## ▶️ How to Run

```bash
# Basic scan
py main.py https://example.com

# Save output to JSON
py main.py https://example.com --output report.json

# Mac / Linux
python main.py https://example.com
python main.py https://example.com --output report.json
```

---

## 📊 Expected Output

```
  Scanning https://example.com ...

  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    🔍 Recon Report
  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  Target: https://example.com
  Status: 200

  Redirect Chain:
    → [200] https://example.com

  ╭────────────┬─────────────────────────────────────────────────╮
  │ Severity   │ Finding                                         │
  ├────────────┼─────────────────────────────────────────────────┤
  │ 🔴 CRITICAL│ Missing HSTS header — vulnerable to stripping   │
  │ 🟡 WARN    │ Missing Content-Security-Policy header          │
  │ 🟡 WARN    │ CORS allows wildcard origin (*)                 │
  │ 🔵 INFO    │ TLS certificate valid for 49 more days          │
  │ 🔵 INFO    │ Server header discloses: nginx/1.18.0           │
  ╰────────────┴─────────────────────────────────────────────────╯

  Summary: 1 CRITICAL  2 WARN  2 INFO
```

---

## 🚦 Severity Guide

| Icon | Level | Meaning |
|------|-------|---------|
| 🔴 | CRITICAL | High risk — fix immediately |
| 🟡 | WARN | Medium risk — should be fixed |
| 🔵 | INFO | Low risk / informational |

---

## 🧰 Tech Stack

- **Python 3.x**
- **httpx** — modern HTTP client
- **rich** — colored terminal output and tables
- **typer** — CLI argument handling
- **dnspython** — DNS resolution
- **ssl / socket** — built-in TLS certificate inspection

---

## 🎯 Use Cases

- Scanning your own websites for security issues
- Bug bounty recon — quick first-pass before going deeper
- Security assessments for clients or course assignments
- Learning what HTTP security headers do in practice
- Portfolio project to demonstrate real-world security skills

---

## ⚠️ Legal Disclaimer

> Only scan websites you **own** or have **explicit written permission** to test.  
> Unauthorized scanning may be illegal. This tool is for educational purposes and ethical security testing only.

---

*Built by **Sunil Bishnoi** — Cybersecurity Student | Network & Web Security | Intermediate Level*
