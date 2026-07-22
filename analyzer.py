"""
analyzer.py - turn raw vulners NSE output into structured, scored findings.
"""
import re
from cvss import severity, SEVERITY_RANK

# vulners lines look like:  CVE-2016-6210   5.9   https://vulners.com/cve/CVE-2016-6210
# and exploit lines end in  *EXPLOIT*
VULN_LINE = re.compile(
    r"(?P<id>(?:CVE|MSF|EDB|PACKETSTORM|[0-9A-Z:_-]+)-?\S*)\s+"
    r"(?P<score>\d{1,2}\.\d)\s+"
    r"(?P<url>https?://\S+)"
    r"(?P<exploit>\s+\*EXPLOIT\*)?"
)

def parse_vulners(text):
    """Extract findings from one port's vulners script output."""
    findings = {}
    for m in VULN_LINE.finditer(text):
        vid = m.group("id")
        score = float(m.group("score"))
        # keep only CVEs for the report; vulners also lists exploit-DB ids etc.
        if not vid.startswith("CVE-"):
            continue
        prev = findings.get(vid)
        if prev and prev["cvss"] >= score:
            continue
        findings[vid] = {
            "cve": vid,
            "cvss": score,
            "cvss_version": "v2",          # free vulners.nse reports v2
            "severity": severity(score, "v2"),
            "exploit_available": bool(m.group("exploit")),
            "reference": m.group("url"),
        }
    return list(findings.values())

def analyze_service(service):
    """Attach a sorted 'vulnerabilities' list to a single service dict."""
    findings = []
    for output in service.get("scripts", {}).values():
        if isinstance(output, str):
            findings.extend(parse_vulners(output))
    # de-dupe across scripts, then sort worst-first
    unique = {f["cve"]: f for f in findings}
    findings = sorted(
        unique.values(),
        key=lambda f: (SEVERITY_RANK[f["severity"]], f["cvss"]),
        reverse=True,
    )
    service["vulnerabilities"] = findings
    return service

def analyze_hosts(hosts):
    """Run analysis across every service on every host."""
    for host in hosts:
        for service in host.get("services", []):
            analyze_service(service)
    return hosts