import subprocess

import pytest
import requests
from click.testing import CliRunner

from main import cli
from src.scanner import DependencyScanner


@pytest.mark.parametrize("error, message", [
    (subprocess.CalledProcessError(1, "pip"), "could not install the packages"),
    (requests.ConnectionError(), "could not get results from the OSV database"),
])
def test_failed_scan_exits_with_code_2(monkeypatch, error, message):
    def broken_scan(self, target):
        raise error

    monkeypatch.setattr(DependencyScanner, "scan_python_packages", broken_scan)

    result = CliRunner().invoke(cli, ["deps", "any-folder"])

    assert result.exit_code == 2
    assert message in result.output
