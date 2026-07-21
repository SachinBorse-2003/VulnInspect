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