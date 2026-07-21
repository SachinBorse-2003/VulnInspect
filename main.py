import argparse
from rich.console import Console
from rich.table import Table
from rich import box

from utils import validate_target
from scanner import scan, ScannerError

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

    for host in hosts:
        print_host(host)
    console.print("[bold green]Scan complete.[/bold green]")

if __name__ == "__main__":
    main()