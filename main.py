import click
from src.scanner import DependencyScanner
from src.reporter import Reporter


@click.group()
def cli():
    """Vulnerability Scanner - Scan web apps and dependencies"""
    pass

@cli.command()
@click.argument('target')
def deps(target):
    """Scan dependencies for vulnerabilities"""
    click.echo(f"Scanning dependencies in: {target}")
    scanner = DependencyScanner()
    results = scanner.scan_python_packages(target)
    reporter = Reporter()
    report = reporter.format_cli_report(results)
    click.echo(report)
    click.echo(reporter.format_plain_summary(results))


if __name__ == '__main__':
    cli()