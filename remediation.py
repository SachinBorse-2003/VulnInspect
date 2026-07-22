
SERVICE_RULES = {
    "ssh": {
        "upgrade": "Upgrade OpenSSH to the current release provided by your OS vendor.",
        "harden": ["Disable password auth in favour of key-based auth; disable root login.",
                   "Restrict access by firewall/allowlist and enable fail2ban."]},
    "apache": {
        "upgrade": "Upgrade Apache httpd to the current supported 2.4.x release.",
        "harden": ["Disable unneeded modules (e.g. mod_cgi if unused) and directory indexing.",
                   "Review Directory/Alias config to prevent path traversal exposure."]},
    "http": {
        "upgrade": "Upgrade the web server to the current supported release.",
        "harden": ["Disable unused modules and directory indexing.",
                   "Add security headers (HSTS, CSP) and front with a WAF where possible."]},
    "nginx": {
        "upgrade": "Upgrade nginx to the current stable release.",
        "harden": ["Disable server tokens; keep TLS config current."]},
    "ftp": {
        "upgrade": "Upgrade the FTP daemon, or replace FTP with SFTP/FTPS.",
        "harden": ["Disable anonymous access; prefer encrypted transfer."]},
    "mysql": {
        "upgrade": "Upgrade MySQL/MariaDB to a supported patched version.",
        "harden": ["Bind to localhost or restrict network access; remove anonymous/test accounts."]},
    "smtp": {
        "upgrade": "Patch the mail server to the current version.",
        "harden": ["Disable open relay; enforce TLS."]},
    "smb": {
        "upgrade": "Patch Samba/SMB to the current version; disable SMBv1.",
        "harden": ["Restrict share access and require authentication."]},
    "telnet": {
        "upgrade": "Disable Telnet entirely and use SSH - Telnet is unencrypted.",
        "harden": ["Remove the telnet service from startup."]},
    "dns": {
        "upgrade": "Upgrade BIND/DNS software to the current release.",
        "harden": ["Restrict recursion and zone transfers to trusted hosts."]},
}

DEFAULT_RULE = {
    "upgrade": "Upgrade the service to the current supported release, or decommission it if unused.",
    "harden": ["Restrict network exposure to trusted hosts only."]}


def _match_rule(service_name, product):
    key_src = f"{service_name} {product}".lower()
    for key, rule in SERVICE_RULES.items():
        if key in key_src:
            return rule
    return DEFAULT_RULE


def urgency(service):
    """Derive patch urgency from the service's findings (already priority-sorted)."""
    vulns = service.get("vulnerabilities", [])
    if any(v.get("kev") for v in vulns):
        return ("IMMEDIATE", "Actively exploited in the wild (CISA KEV) - patch now.")
    top = vulns[0] if vulns else None
    if top and top.get("severity") == "CRITICAL":
        return ("URGENT", "Critical-severity issue present - patch this cycle.")
    if top and top.get("severity") == "HIGH":
        return ("HIGH", "High-severity issue - prioritise in the next patch cycle.")
    if vulns:
        return ("MEDIUM", "Schedule as part of routine maintenance.")
    return ("NONE", "No known vulnerabilities matched.")


def remediate_service(service):
    rule = _match_rule(service.get("service", ""), service.get("product", ""))
    level, reason = urgency(service)
    service["remediation"] = {
        "urgency": level,
        "reason": reason,
        "primary": rule["upgrade"],
        "hardening": rule["harden"],
    }
    return service


def remediate_hosts(hosts):
    for host in hosts:
        for svc in host.get("services", []):
            remediate_service(svc)
    return hosts