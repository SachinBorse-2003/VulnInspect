import ipaddress
import re

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)

def validate_target(target):
    target = target.strip()
    try:
        ipaddress.ip_address(target)   # valid IPv4/IPv6?
        return target
    except ValueError:
        pass
    if DOMAIN_RE.match(target):         # otherwise a domain?
        return target.lower()
    raise ValueError(f"'{target}' is not a valid IP address or domain name.")

def cvss_to_severity(score, version="2.0"):
    """Map a CVSS base score to a severity label using the bands for that
    CVSS version. v2 has NO 'Critical' rating; v3.x does. Getting this right
    is the difference between understanding CVSS and just printing a number."""
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "UNKNOWN"

    if str(version).startswith("3"):          # CVSS v3.x bands
        if s >= 9.0: return "CRITICAL"
        if s >= 7.0: return "HIGH"
        if s >= 4.0: return "MEDIUM"
        if s > 0.0:  return "LOW"
        return "NONE"
    else:                                     # CVSS v2 bands (no Critical)
        if s >= 7.0: return "HIGH"
        if s >= 4.0: return "MEDIUM"
        if s > 0.0:  return "LOW"
        return "NONE"

SEVERITY_COLOR = {
    "CRITICAL": "bold white on red", "HIGH": "bold red",
    "MEDIUM": "yellow", "LOW": "cyan", "NONE": "green", "UNKNOWN": "dim",
}    