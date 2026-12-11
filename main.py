import json
import sys

import click

from src.scanner import DependencyScanner
from src.reporter import Reporter


@click.group()
def cli():
    """Vulnerability Scanner - Scan web apps and dependencies"""


@cli.command()
@click.argument("target")
@click.option("--json", "as_json", is_flag=True, help="Print results as JSON.")
def deps(target, as_json):
    """Scan dependencies for vulnerabilities"""
    scanner = DependencyScanner()
    reporter = Reporter()

    if as_json:
        results = scanner.scan_python_packages(target)
        click.echo(json.dumps(results, indent=2))
    else:
        click.echo(f"Scanning dependencies in: {target}")
        results = scanner.scan_python_packages(target)
        click.echo(reporter.format_cli_report(results))
        click.echo(reporter.format_plain_summary(results))

    # Exit code 1 tells scripts and CI that problems were found.
    if results["vulnerabilities"]:
        sys.exit(1)


if __name__ == "__main__":
    cli()
