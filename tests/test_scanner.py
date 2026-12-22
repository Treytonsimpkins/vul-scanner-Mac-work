import pytest

from src.scanner import DependencyScanner


# ---- Version comparison ----

def test_highest_fix_version_picks_newest():
    scanner = DependencyScanner()
    assert scanner.highest_fix_version(["2.31.0", "2.32.4", "2.20.0"]) == "2.32.4"


def test_highest_fix_version_skips_git_hashes():
    # OSV sometimes returns git commit hashes as fix versions.
    # Those can't be compared as versions, so they should be ignored.
    scanner = DependencyScanner()
    fixes = ["c45d7c49ea75133e52ab22a8e9e13173938e36ff", "2.32.4"]
    assert scanner.highest_fix_version(fixes) == "2.32.4"


# ---- Scan behavior (network and venv calls are replaced with fakes) ----

@pytest.fixture
def fake_scan(tmp_path, monkeypatch):
    scanner = DependencyScanner()

    # scan_python_packages deletes the venv folder when it finishes,
    # so the fake venv must exist on disk.
    venv_dir = tmp_path / "venv"
    (venv_dir / "bin").mkdir(parents=True)
    fake_python = str(venv_dir / "bin" / "python")

    monkeypatch.setattr(scanner, "read_requirements",
                        lambda folder: [("requests", "2.19.0")])
    monkeypatch.setattr(scanner, "create_test_environment",
                        lambda folder: fake_python)
    monkeypatch.setattr(scanner, "list_installed_packages",
                        lambda python_path: [("requests", "2.19.0"), ("idna", "2.7")])
    return scanner, tmp_path


def test_duplicate_cves_are_reported_once(fake_scan, monkeypatch):
    scanner, folder = fake_scan
    # Two OSV records (two GHSA ids) that share the same CVE alias.
    first = {"id": "GHSA-aaaa-aaaa-aaaa", "aliases": ["CVE-2024-0001"],
             "summary": "first", "database_specific": {"severity": "HIGH"}}
    second = {"id": "GHSA-bbbb-bbbb-bbbb", "aliases": ["CVE-2024-0001"],
              "summary": "second", "database_specific": {"severity": "HIGH"}}
    monkeypatch.setattr(scanner, "query_osv", lambda name, version: [first, second])

    results = scanner.scan_python_packages(str(folder))

    cves = [v["cve"] for v in results["vulnerabilities"] if v["package"] == "requests"]
    assert cves == ["CVE-2024-0001"]


def test_direct_and_transitive_labels(fake_scan, monkeypatch):
    scanner, folder = fake_scan
    vuln = {"id": "GHSA-cccc-cccc-cccc", "aliases": ["CVE-2024-0002"],
            "summary": "example", "database_specific": {"severity": "LOW"}}
    monkeypatch.setattr(scanner, "query_osv", lambda name, version: [vuln])

    results = scanner.scan_python_packages(str(folder))

    # requests is in requirements.txt (direct); idna is only installed as a dependency.
    labels = {v["package"]: v["direct"] for v in results["vulnerabilities"]}
    assert labels == {"requests": True, "idna": False}

def test_fix_version_skips_git_hashes():
    scanner = DependencyScanner()
    record = {
        "affected": [{
            "ranges": [{
                "events": [
                    {"introduced": "0"},
                    {"fixed": "c45d7c49ea75133e52ab22a8e9e13173938e36ff"},
                ]
            }]
        }]
    }
    assert scanner.get_fix_version(record) == "Unknown"

def test_unpinned_requirements_are_reported(tmp_path, capsys):
    (tmp_path / "requirements.txt").write_text("requests>=2.0\n")

    scanner = DependencyScanner()
    packages = scanner.read_requirements(str(tmp_path))

    captured = capsys.readouterr()

    assert packages == [("requests", None)]
    assert "requests>=2.0" in captured.err

def test_unpinned_package_is_labeled_direct(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("requests>=2.0\n")
    fake_python = str(tmp_path / "env" / "bin" / "python")

    scanner = DependencyScanner()
    monkeypatch.setattr(scanner, "create_test_environment", lambda folder: fake_python)
    monkeypatch.setattr(scanner, "list_installed_packages", lambda path: [("requests", "2.32.5")])
    monkeypatch.setattr(scanner, "query_osv", lambda name, version: [{"id": "FAKE-1"}])

    results = scanner.scan_python_packages(str(tmp_path))

    assert results["vulnerabilities"][0]["direct"] is True