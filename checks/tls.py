import ssl
import socket
from datetime import datetime

def check_tls(hostname):
    findings = []
    try:
        ctx = ssl.create_default_context()
        conn = ctx.wrap_socket(socket.socket(), server_hostname=hostname)
        conn.settimeout(10)
        conn.connect((hostname, 443))
        cert = conn.getpeercert()
        conn.close()

        # Check expiry
        expire_str = cert.get("notAfter", "")
        if expire_str:
            expire_date = datetime.strptime(expire_str, "%b %d %H:%M:%S %Y %Z")
            days_left = (expire_date - datetime.utcnow()).days
            if days_left < 0:
                findings.append(("CRITICAL", f"TLS certificate has EXPIRED ({abs(days_left)} days ago)"))
            elif days_left < 14:
                findings.append(("CRITICAL", f"TLS certificate expires in {days_left} days"))
            elif days_left < 30:
                findings.append(("WARN", f"TLS certificate expires in {days_left} days"))
            else:
                findings.append(("INFO", f"TLS certificate valid for {days_left} more days"))

    except ssl.SSLCertVerificationError:
        findings.append(("CRITICAL", "TLS certificate verification FAILED — invalid or self-signed cert"))
    except ssl.SSLError as e:
        findings.append(("WARN", f"TLS/SSL error: {e}"))
    except Exception as e:
        findings.append(("INFO", f"TLS check skipped (non-HTTPS or unreachable): {e}"))

    return findings
