import subprocess

import pytest

from system import CommandError, TransientCommandError, atomic_write, run


def test_atomic_write_only_rewrites_changed_content(tmp_path):
    path = tmp_path / "managed" / "file"
    assert atomic_write(path, "first\n", mode=0o600)
    first_inode = path.stat().st_ino
    assert not atomic_write(path, "first\n", mode=0o600)
    assert path.stat().st_ino == first_inode
    assert atomic_write(path, "second\n", mode=0o600)
    assert path.read_text() == "second\n"


def test_run_reports_only_generic_command_failure(monkeypatch):
    completed = subprocess.CompletedProcess(["mdatp"], 1, "secret", "secret")
    monkeypatch.setattr("system.subprocess.run", lambda *args, **kwargs: completed)
    with pytest.raises(CommandError) as error:
        run(["/usr/bin/mdatp", "health"])
    assert "secret" not in str(error.value)


def test_run_classifies_transient_network_failure(monkeypatch):
    completed = subprocess.CompletedProcess(
        ["apt-get"], 1, "", "Temporary failure resolving 'packages.example'"
    )
    monkeypatch.setattr("system.subprocess.run", lambda *args, **kwargs: completed)
    with pytest.raises(TransientCommandError):
        run(["/usr/bin/apt-get", "update"])
