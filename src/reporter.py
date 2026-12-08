from typing import Dict


class Reporter:
    """Generates reports from scan results"""

    def format_cli_report(self, results: Dict) -> str:
        """Format scan results for CLI display"""
        output = "\n" + "=" * 60 + "\n"
        output += "VULNERABILITY SCAN REPORT\n"
        output += "=" * 60 + "\n\n"

        if results['vulnerabilities']:
            output += "🐧 VULNERABILITIES FOUND:\n"
            for vuln in results['vulnerabilities']:
                output += f"\n  Package: {vuln['package']} ({vuln['version']})\n"
                output += f"     CVE: {vuln['cve']}\n"
                output += f"     Severity: {vuln['severity']}\n"
                output += f"     Fix: upgrade to {vuln['fix_version']}\n"
                output += f"     {vuln['description']}\n"
        else:
            output += "No vulnerabilities found!\n\n"

        if results['recommended']:
            output += "\nRECOMMENDED UPGRADES:\n"
            for rec in results['recommended']:
                output += f"   • {rec['package']}: upgrade from {rec['version']} to {rec['upgrade_to']} (fixes {rec['count']} CVEs)\n"

        if results['safe_packages']:
            output += f"\nSAFE PACKAGES ({len(results['safe_packages'])}):\n"
            for pkg in results['safe_packages'][:5]:
                output += f"   • {pkg['package']} ({pkg['version']})\n"

        output += "\n" + "=" * 60 + "\n"
        return output