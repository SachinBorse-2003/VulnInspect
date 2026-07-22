import argparse
from rich.console import Console
from rich.table import Table
from rich import box

from utils import validate_target
from scanner import scan, ScannerError
from analyzer import analyze_hosts
from prioritize import prioritize, priority_summary
from remediation import remediate_hosts

console = Console()

def print_host(host):
    title = f"Target: {host['ip']}"
    if host["hostname"]:
        title += f" ({host['hostname']})"
    if not host["services"]:
        console.print(f"[dim]No open ports found on {host['ip']}.[/dim]")
        return
        
    table = Table(title=title, box=box.SIMPLE_HEAVY)
    table.add_column("PORT", justify="right", style="cyan")
    table.add_column("SERVICE", style="magenta")
    table.add_column("VERSION", style="green")
    for s in host["services"]:
        version = f"{s['product']} {s['version']}".strip()
        table.add_row(f"{s['port']}/{s['proto']}", s["service"], version or "-")
    console.print(table)

def print_findings(host):
    colours = {"CRITICAL": "bold red", "HIGH": "red",
               "MEDIUM": "yellow", "LOW": "cyan", "NONE": "green", "UNKNOWN": "white"}
    for s in host["services"]:
        vulns = s.get("vulnerabilities", [])
        if not vulns:
            continue
        header = f"{s['service']} {s['product']} {s['version']}".strip()
        console.print(f"\n[bold]{header}[/bold]  (port {s['port']})")
        for v in vulns:
            c = colours.get(v["severity"], "white")
            tag = "  [bold magenta]EXPLOIT[/bold magenta]" if v["exploit_available"] else ""
            console.print(
                f"  {v['cve']}  [{c}]{v['severity']}[/{c}]  "
                f"CVSS {v['cvss']} ({v['cvss_version']}){tag}"
            )
            console.print(f"    [dim]{v['reference']}[/dim]")    

def print_findings(host, top=8):
    colours = {"CRITICAL": "bold red", "HIGH": "red",
               "MEDIUM": "yellow", "LOW": "cyan", "NONE": "green", "UNKNOWN": "white"}
    for s in host["services"]:
        vulns = s.get("vulnerabilities", [])
        if not vulns:
            continue
        header = f"{s['service']} {s['product']} {s['version']}".strip()
        console.print(f"\n[bold]{header}[/bold]  (port {s['port']})")

        # always surface actively-exploited CVEs; fill remaining slots by priority
        kev_items = [v for v in vulns if v.get("kev")]
        others = [v for v in vulns if not v.get("kev")]
        shown = kev_items + others[:max(0, top - len(kev_items))]

        for v in shown:
            c = colours.get(v["severity"], "white")
            kev_tag = "  [bold white on red] KEV [/bold white on red]" if v.get("kev") else ""
            console.print(
                f"  {v['cve']}  [{c}]{v['severity']}[/{c}]  "
                f"CVSS {v['cvss']} ({v['cvss_version']})  "
                f"EPSS {v.get('epss', 0.0) * 100:4.1f}%{kev_tag}"
            )
        remaining = len(vulns) - len(shown)
        if remaining > 0:
            console.print(f"  [dim]... and {remaining} more lower-priority findings[/dim]")
        rem = s.get("remediation")
        if rem:
            u_colours = {"IMMEDIATE": "bold white on red", "URGENT": "bold red",
                         "HIGH": "red", "MEDIUM": "yellow", "NONE": "green"}
            uc = u_colours.get(rem["urgency"], "white")
            console.print(f"  [{uc}] FIX [{rem['urgency']}] [/{uc}] {rem['primary']}")
    

def main():
    parser = argparse.ArgumentParser(
        prog="vulninspect",
        description="VulnInspect - CLI vulnerability assessment tool",
    )
    parser.add_argument("target", help="IP address or domain to scan")
    parser.add_argument("-p", "--ports", help="Port list, e.g. 22,80,443 or 1-1024")
    parser.add_argument("--top-ports", type=int, default=1000,
                        help="Scan the N most common ports (default: 1000)")
    args = parser.parse_args()

    try:
        target = validate_target(args.target)
    except ValueError as e:
        console.print(f"[red]Invalid target:[/red] {e}")
        return

    console.print(f"[cyan]Scanning {target} ...[/cyan]")
    try:
        hosts = scan(target, ports=args.ports, top_ports=args.top_ports)
    except ScannerError as e:
        console.print(f"[red]Scan failed:[/red] {e}")
        return

    if not hosts:
        console.print("[yellow]No hosts responded. Target may be down or filtered.[/yellow]")
        return

    hosts = analyze_hosts(hosts)
    hosts = prioritize(hosts) 
    hosts = remediate_hosts(hosts)

    for host in hosts:
        print_host(host)
        print_findings(host)
        
    ps = priority_summary(hosts)
    console.print(
        f"\n[bold]Priority:[/bold] {ps['total']} findings  |  "
        f"[bold white on red]{ps['kev']} actively exploited (KEV)[/bold white on red]  |  "
        f"{ps['high_epss']} with EPSS ≥ 50%"
    )

    console.print("[bold green]Scan complete.[/bold green]")

if __name__ == "__main__":
    main()