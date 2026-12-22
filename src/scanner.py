import os
import requests
import subprocess
import sys
import tempfile
import shutil
from typing import Dict
from packaging.requirements import InvalidRequirement, Requirement
from packaging.requirements import Requirement, InvalidRequirement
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
                if not line or line.startswith("#"):
                    continue
                if "==" not in line:
                    print(f"Warning: '{line}' is not pinned with ==, so the version checked may not be the one you use.", file=sys.stderr)
                    try:
                        packages.append((Requirement(line.split(" #")[0]).name, None))
                    except InvalidRequirement:
                        pass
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

    def create_test_environment(self, folder: str) -> str:
        """Create a temporary venv, install the project's requirements, and return its Python path."""
        env_dir = tempfile.mkdtemp(prefix="venv_")
        try:
            subprocess.run([sys.executable, "-m", "venv", env_dir], check=True)

            bin_dir = "Scripts" if os.name == "nt" else "bin"
            python_path = os.path.join(env_dir, bin_dir, "python")

            requirements_path = os.path.join(folder, "requirements.txt")
            subprocess.run(
                [python_path, "-m", "pip", "install", "-r", requirements_path],
                stdout=subprocess.DEVNULL,
                check=True,
            )
        except Exception:
            shutil.rmtree(env_dir, ignore_errors=True)
            raise
        return python_path

    def list_installed_packages(self, python_path: str) -> list:
        """Run pip freeze in the test environment and return (name, version) pairs."""
        result = subprocess.run(
            [python_path, "-m", "pip", "freeze"],
            capture_output=True,
            text=True,
            check=True,
        )
        packages = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line or "==" not in line:
                continue
            name, version = line.split("==", 1)
            packages.append((name.strip(), version.strip()))
        return packages

    def get_fix_version(self, vuln: dict) -> str:
        """Get the first real fixed version OSV lists for this vulnerability."""
        for affected in vuln.get("affected", []):
            for version_range in affected.get("ranges", []):
                for event in version_range.get("events", []):
                    if "fixed" in event:
                        try:
                            Version(event["fixed"])
                        except InvalidVersion:
                            continue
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

        direct_names = {name.lower() for name, _ in self.read_requirements(target_path)}
        python_path = self.create_test_environment(target_path)
        env_dir = os.path.dirname(os.path.dirname(python_path))
        try:
            packages = self.list_installed_packages(python_path)
        finally:
            shutil.rmtree(env_dir, ignore_errors=True)
        if direct_names:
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
                    "direct": name.lower() in direct_names,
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