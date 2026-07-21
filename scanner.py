import shutil
import nmap

class ScannerError(Exception):
    """Raised when the scan can't run."""

def scan(target, ports=None, top_ports=1000):
    if shutil.which("nmap") is None:
        raise ScannerError("nmap not found in the container image.")

    # Choose the port selection part of the nmap arguments.
    port_arg = f"-p {ports}" if ports else f"--top-ports {top_ports}"

    nm = nmap.PortScanner()
    # -sV -> service + version detection   |   -T4 -> faster timing
    nm.scan(hosts=target, arguments=f"-sV -T4 {port_arg}")

    hosts = []
    for host in nm.all_hosts():
        node = nm[host]
        services = []
        for proto in node.all_protocols():          # normally 'tcp'
            for port in sorted(node[proto]):
                info = node[proto][port]
                if info.get("state") != "open":
                    continue
                services.append({
                    "port": port,
                    "proto": proto,
                    "service": info.get("name", "") or "unknown",
                    "product": info.get("product", ""),
                    "version": info.get("version", ""),
                    "cpe": info.get("cpe", ""),   # feeds CVE mapping later
                })
        hosts.append({
            "ip": host,
            "hostname": node.hostname() or "",
            "state": node.state(),
            "services": services,
        })
    return hosts