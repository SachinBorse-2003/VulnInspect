import json
import os
import time
import urllib.request
import urllib.error

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_CACHE = "kev_cache.json"
CACHE_MAX_AGE = 86400  # re-download KEV at most once a day


def load_kev(cache_path=KEV_CACHE):
    """Return a set of CVE IDs in CISA's Known Exploited Vulnerabilities catalog."""
    if os.path.exists(cache_path) and (time.time() - os.path.getmtime(cache_path)) < CACHE_MAX_AGE:
        try:
            with open(cache_path, "r", encoding="utf-8") as fh:
                return {v["cveID"] for v in json.load(fh).get("vulnerabilities", [])}
        except (json.JSONDecodeError, KeyError):
            pass  # cache corrupt: fall through and re-download

    try:
        with urllib.request.urlopen(KEV_URL, timeout=15) as resp:
            raw = resp.read()
        with open(cache_path, "wb") as fh:
            fh.write(raw)
        return {v["cveID"] for v in json.loads(raw).get("vulnerabilities", [])}
    except (urllib.error.URLError, json.JSONDecodeError, TimeoutError):
        return set()  # offline: degrade gracefully, no KEV tags


def fetch_epss(cve_ids):
    """Return {cve_id: epss_probability}. Bulk-queried in chunks of 100."""
    scores = {}
    cves = [c for c in cve_ids if c.startswith("CVE-")]
    for i in range(0, len(cves), 100):
        batch = cves[i:i + 100]
        url = f"{EPSS_URL}?cve={','.join(batch)}"
        try:
            with urllib.request.urlopen(url, timeout=15) as resp:
                data = json.loads(resp.read())
            for row in data.get("data", []):
                scores[row["cve"]] = float(row["epss"])
        except Exception:
            continue  # one bad batch shouldn't kill the rest
    return scores


def prioritize(hosts, kev=None, epss=None):
    """Attach kev/epss to every finding and re-sort each service by real risk."""
    all_cves = {
        v["cve"]
        for host in hosts
        for svc in host.get("services", [])
        for v in svc.get("vulnerabilities", [])
    }
    if kev is None:
        kev = load_kev()
    if epss is None:
        epss = fetch_epss(all_cves)

    for host in hosts:
        for svc in host.get("services", []):
            for v in svc.get("vulnerabilities", []):
                v["kev"] = v["cve"] in kev
                v["epss"] = epss.get(v["cve"], 0.0)
            svc["vulnerabilities"].sort(
                key=lambda v: (v["kev"], v["epss"], v["cvss"]),
                reverse=True,
            )
    return hosts


def priority_summary(hosts):
    """Counts for the CLI summary line."""
    total = kev_count = high_epss = 0
    for host in hosts:
        for svc in host.get("services", []):
            for v in svc.get("vulnerabilities", []):
                total += 1
                if v.get("kev"):
                    kev_count += 1
                if v.get("epss", 0) >= 0.5:
                    high_epss += 1
    return {"total": total, "kev": kev_count, "high_epss": high_epss}