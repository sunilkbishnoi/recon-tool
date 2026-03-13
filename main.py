import typer
from scanner import scan
from reporter import print_report, save_json
from typing import Optional

app = typer.Typer(help="🔍 Smart HTTP Recon & Anomaly Fingerprinter")


@app.command()
def run(
    url: str = typer.Argument(..., help="Target URL to scan (e.g. https://example.com)"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Save results to JSON file"),
):
    """Scan a target URL for security misconfigurations."""

    # Auto-add https if no scheme
    if not url.startswith("http://") and not url.startswith("https://"):
        url = "https://" + url

    typer.echo(f"\n  Scanning {url} ...")

    results = scan(url)
    print_report(results)

    if output:
        save_json(results, output)


if __name__ == "__main__":
    app()
