"""
CVSS scoring: map a base score to a severity label.

Critical subtlety: severity BANDS differ between CVSS versions.
  - v2 has NO 'Critical' rating. Bands: Low 0.0-3.9, Medium 4.0-6.9, High 7.0-10.0
  - v3.x adds Critical. Bands: Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-10.0

The free `vulners` NSE script emits CVSS v2 scores, so applying v3 bands to
them would wrongly stamp 'CRITICAL' on scores that are only 'High' under v2.
We therefore track WHICH version a score is and band it accordingly.
"""

def severity_v2(score):
    s = float(score)
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    if s > 0.0:
        return "LOW"
    return "NONE"

def severity_v3(score):
    s = float(score)
    if s >= 9.0:
        return "CRITICAL"
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    if s > 0.0:
        return "LOW"
    return "NONE"

def severity(score, version="v2"):
    """Band a CVSS score using the correct table for its version."""
    try:
        return severity_v3(score) if version == "v3" else severity_v2(score)
    except (TypeError, ValueError):
        return "UNKNOWN"

# Used later for sorting/colouring. CRITICAL only ever comes from v3 scores.
SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0, "UNKNOWN": 0}