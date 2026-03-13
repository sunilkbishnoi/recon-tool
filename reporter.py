import json
from rich.console import Console
from rich.table import Table
from rich import box
from rich.text import Text

console = Console()

SEVERITY_COLORS = {
    "CRITICAL": "bold red",
    "WARN": "bold yellow",
    "INFO": "cyan",
}

SEVERITY_ICONS = {
    "CRITICAL": "🔴",
    "WARN":     "🟡",
    "INFO":     "🔵",
}


def print_report(results: dict):
    url = results["url"]
    findings = results["findings"]
    chain = results["redirect_chain"]
    status = results["status_code"]

    console.print(f"\n[bold white]━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/bold white]")
    console.print(f"[bold green]  🔍 Recon Report[/bold green]")
    console.print(f"[bold white]━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/bold white]\n")
    console.print(f"  [bold]Target:[/bold] {url}")
    console.print(f"  [bold]Status:[/bold] {status}\n")

    # Redirect chain
    if chain:
        console.print("[bold white]  Redirect Chain:[/bold white]")
        for hop in chain:
            console.print(f"    → [{hop['status']}] {hop['url']}")
        console.print()

    # Findings table
    table = Table(box=box.ROUNDED, show_header=True, header_style="bold white")
    table.add_column("Severity", width=10)
    table.add_column("Finding")

    # Sort: CRITICAL first, then WARN, then INFO
    order = {"CRITICAL": 0, "WARN": 1, "INFO": 2}
    sorted_findings = sorted(findings, key=lambda x: order.get(x[0], 99))

    for severity, message in sorted_findings:
        icon = SEVERITY_ICONS.get(severity, "")
        color = SEVERITY_COLORS.get(severity, "white")
        table.add_row(
            Text(f"{icon} {severity}", style=color),
            message
        )

    console.print(table)

    # Summary
    critical = sum(1 for s, _ in findings if s == "CRITICAL")
    warn = sum(1 for s, _ in findings if s == "WARN")
    info = sum(1 for s, _ in findings if s == "INFO")

    console.print(f"\n  [bold]Summary:[/bold] [red]{critical} CRITICAL[/red]  [yellow]{warn} WARN[/yellow]  [cyan]{info} INFO[/cyan]\n")


def save_json(results: dict, path: str):
    with open(path, "w") as f:
        json.dump(results, f, indent=2)
    console.print(f"[green]  ✅ Report saved to {path}[/green]\n")
