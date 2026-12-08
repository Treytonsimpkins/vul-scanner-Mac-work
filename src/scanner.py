import os
import requests
from typing import Dict
from packaging.version import Version, InvalidVersion


class DependencyScanner:
    """Scans Python packages for known vulnerabilities using the OSV API."""

    def read_requirements(self, folder: str) -> list:
        path = os.path.join(folder, "requirements.txt")
        if not os.path.exists(path):
            return []

        packages = []
        with open(path, "r") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "==" not in line:
                    continue
                name, version = line.split("==", 1)
                packages.append((name.strip(), version.strip()))
        return packages

    def query_osv(self, name: str, version: str) -> list:
        """Ask OSV for known vulnerabilities in one PyPI package version."""
        payload = {
            "package": {"name": name, "ecosystem": "PyPI"},
            "version": version,
        }
        response = requests.post("https://api.osv.dev/v1/query", json=payload, timeout=10)
        response.raise_for_status()
        return response.json().get("vulns", [])

    def get_fix_version(self, vuln: dict) -> str:
        """Get the fixed version OSV lists for this vulnerability."""
        for affected in vuln.get("affected", []):
            for version_range in affected.get("ranges", []):
                for event in version_range.get("events", []):
                    if "fixed" in event:
                        return event["fixed"]
        return "Unknown"

    def highest_fix_version(self, fix_versions: list) -> str:
        """Return the newest real version from a list of fix versions."""
        valid = []
        for v in fix_versions:
            try:
                valid.append(Version(v))
            except InvalidVersion:
                continue
        if not valid:
            return "Unknown"
        return str(max(valid))

    def scan_python_packages(self, target_path: str) -> Dict:
        """Scan a folder's requirements.txt and check each package against OSV."""
        results = {
            "vulnerabilities": [],
            "safe_packages": [],
            "files_scanned": [],
            "recommended": [],
        }

        packages = self.read_requirements(target_path)
        if packages:
            results["files_scanned"].append(os.path.join(target_path, "requirements.txt"))

        for name, version in packages:
            vulns = self.query_osv(name, version)

            if not vulns:
                results["safe_packages"].append({"package": name, "version": version})
                continue

            seen = set()
            for vuln in vulns:
                cve = next((a for a in vuln.get("aliases", []) if a.startswith("CVE-")), vuln["id"])
                if cve in seen:
                    continue
                seen.add(cve)
                results["vulnerabilities"].append({
                    "package": name,
                    "version": version,
                    "cve": cve,
                    "severity": vuln.get("database_specific", {}).get("severity", "UNKNOWN"),
                    "fix_version": self.get_fix_version(vuln),
                    "description": vuln.get("summary", "No summary provided"),
                })

            fix_versions = [self.get_fix_version(v) for v in vulns]
            results["recommended"].append({
                "package": name,
                "version": version,
                "upgrade_to": self.highest_fix_version(fix_versions),
                "count": len(seen),
            })

        return results