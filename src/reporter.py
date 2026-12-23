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
                output += f"     Type: {'Direct' if vuln['direct'] else 'Transitive'}\n"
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
            output += f"\nNO KNOWN VULNERABILITIES IDENTIFIED ({len(results['safe_packages'])}):\n"
            for pkg in results['safe_packages'][:5]:
                output += f"   • {pkg['package']} ({pkg['version']})\n"

        output += "\n" + "=" * 60 + "\n"
        return output



    def format_plain_summary(self, results: Dict) -> str:
        """Format scan results for plain English summary"""
        if not results['recommended']:
            return "\nGood news: no known security problems were found in your libraries. Keep your dependencies up to date to stay secure!\n"

        lines = ["\nIN PLAIN ENGLISH:\n"]
        for rec in results['recommended']:
            lines.append(
                f"Your project uses {rec['package']} version {rec['version']}, "
                f"which has {rec['count']} known security problem(s). "
            )
            if rec['upgrade_to'] == "Unknown":
                lines.append("No fix version is published yet, so check the advisory for workarounds.\n")
            else:
                lines.append(f"Updating to version {rec['upgrade_to']} should fix these problems.\n")
        return "".join(lines)
