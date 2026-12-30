from importlib import metadata
from unittest.mock import Mock

from app.services import semgrep_config


def test_missing_cli(monkeypatch):
    monkeypatch.setattr(semgrep_config.shutil, "which", lambda _: None)
    result = semgrep_config.validate_semgrep_installation()
    assert not result["installed"]
    assert result["version"] is None


def test_installed_cli_reports_matching_distribution(monkeypatch, tmp_path):
    monkeypatch.setattr(semgrep_config.shutil, "which", lambda _: str(tmp_path / "semgrep"))
    monkeypatch.setattr(semgrep_config.sysconfig, "get_path", lambda _: str(tmp_path))
    monkeypatch.setattr(metadata, "version", lambda _: "1.10.0")
    result = semgrep_config.validate_semgrep_installation()
    assert result == {"installed": True, "version": "1.10.0", "recommendation": None}


def test_external_cli_cannot_inherit_local_version(monkeypatch, tmp_path):
    monkeypatch.setattr(semgrep_config.shutil, "which", lambda _: str(tmp_path / "semgrep"))
    version = Mock()
    monkeypatch.setattr(metadata, "version", version)
    result = semgrep_config.validate_semgrep_installation()
    assert result["installed"]
    assert result["version"] is None
    version.assert_not_called()
