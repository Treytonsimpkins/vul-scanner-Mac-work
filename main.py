import json
import subprocess
import sys

import click
import requests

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

    if not as_json:
        click.echo(f"Scanning dependencies in: {target}")

    # Exit code 2 means the scan failed, so it isn't confused with "problems found".
    try:
        results = scanner.scan_python_packages(target)
    except subprocess.CalledProcessError:
        click.echo("Error: could not install the packages. Check your internet connection and requirements.txt.", err=True)
        sys.exit(2)
    except requests.RequestException:
        click.echo("Error: could not get results from the OSV database. Try again later.", err=True)
        sys.exit(2)

    if as_json:
        click.echo(json.dumps(results, indent=2))
    else:
        click.echo(reporter.format_cli_report(results))
        click.echo(reporter.format_plain_summary(results))

    # Exit code 1 tells scripts and CI that problems were found.
    if results["vulnerabilities"]:
        sys.exit(1)


if __name__ == "__main__":
    cli()