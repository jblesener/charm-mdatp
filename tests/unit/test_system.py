import subprocess

import pytest

from system import (
    DETAIL_LIMIT,
    CommandError,
    TransientCommandError,
    atomic_write,
    failure_detail,
    run,
)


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


FAKE_GUID = "00000000-1111-2222-3333-444444444444"
FAKE_BASE64 = "RkFLRS1OT1QtQS1TRUNSRVQtRkFLRS1OT1QtQS1TRUNSRVQ="


def failed(stderr="", stdout="", returncode=1):
    return subprocess.CompletedProcess(["command"], returncode, stdout, stderr)


def test_run_logs_stderr_and_keeps_the_exception_generic(monkeypatch, caplog):
    result = failed("E: Unable to locate package mdatp\n", "Reading package lists...", 100)
    monkeypatch.setattr("system.subprocess.run", lambda *args, **kwargs: result)
    with pytest.raises(CommandError) as error:
        run(["/usr/bin/apt-get", "install", "argument-value"])
    assert str(error.value) == "/usr/bin/apt-get exited with status 100"
    assert [(record.levelname, record.getMessage()) for record in caplog.records] == [
        (
            "WARNING",
            "/usr/bin/apt-get exited with status 100: E: Unable to locate package mdatp",
        )
    ]


def test_run_logs_transient_failures_and_keeps_the_exception_generic(monkeypatch, caplog):
    result = failed("Temporary failure resolving 'packages.example'")
    monkeypatch.setattr("system.subprocess.run", lambda *args, **kwargs: result)
    with pytest.raises(TransientCommandError) as error:
        run(["/usr/bin/apt-get", "update"])
    assert str(error.value) == "temporary failure while running /usr/bin/apt-get"
    assert "Temporary failure resolving 'packages.example'" in caplog.text


@pytest.mark.parametrize(("returncode", "check"), [(0, True), (1, False)])
def test_run_logs_nothing_on_success_or_without_check(monkeypatch, caplog, returncode, check):
    result = failed("a warning", "output", returncode)
    monkeypatch.setattr("system.subprocess.run", lambda *args, **kwargs: result)
    assert run(["/usr/bin/mdatp", "health"], check=check) is result
    assert not caplog.records


def test_failure_detail_uses_stdout_only_when_stderr_is_empty():
    assert failure_detail(failed("from stderr", "from stdout")) == "from stderr"
    assert failure_detail(failed(" \n", "from stdout")) == "from stdout"
    assert failure_detail(failed()) == "no output"


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("bad URL http://fake-user:fake-pass@host.example:3128/x", "bad URL [redacted]"),
        ("bad URL http://internal.example:3128", "bad URL [redacted]"),
        ("bad URL https://packages.microsoft.com/x?sig=fake", "bad URL [redacted]"),
        ("bad URL https://packages.microsoft.com@internal.example/", "bad URL [redacted]"),
        ("cannot use fake-user:fake-pass@host.example", "cannot use [redacted]"),
        ("no route to internal.example:3128 now", "no route to [redacted] now"),
        ("no route to internal.example port 3128 now", "no route to [redacted] now"),
        ("Could not resolve proxy: internal", "Could not resolve proxy [redacted]"),
        ("password=fake value\nnext line", "password [redacted] next line"),
        ('"accessToken": "fake", "a": "b"', '"accessToken [redacted]'),
        ("Authorization: Bearer fake", "Authorization [redacted]"),
        ('org_id : "fake"', "org_id [redacted]"),
        ('edr_group_ids : "fake"', "edr_group_id [redacted]"),
        ("tenant fake.example is unknown", "tenant [redacted]"),
        ("api_key: fake", "api_key [redacted]"),
        ("sigCer=fake", "sigCer [redacted]"),
        ("no route to 192.0.2.1.", "no route to [redacted]."),
        ("got eyJmYWtl.eyJmYWtl.ZmFrZQ here", "got [redacted] here"),
        (f"device {FAKE_GUID} is unknown", "device [redacted] is unknown"),
        (f"blob {FAKE_BASE64} is invalid", "blob [redacted] is invalid"),
        (f"id {'0123456789abcdef' * 2} is invalid", "id [redacted] is invalid"),
        ("a\n-----BEGIN KEY-----\nfake\nZmFrZQ==\n-----END KEY-----\nb", "a [redacted] b"),
        ("before\n-----BEGIN CERTIFICATE-----\nfake\nZmFrZQ==", "before [redacted]"),
        ('cannot parse {"a": {"b": "fake"},\n"c": "fake"}', "cannot parse [redacted]"),
        ('cannot parse "{\\"a\\": \\"fake\\"}"', 'cannot parse "[redacted]'),
    ],
)
def test_failure_detail_redacts(output, expected):
    assert failure_detail(failed(output)) == expected
    assert failure_detail(failed(stdout=output)) == expected


@pytest.mark.parametrize(
    "output",
    [
        "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)",
        "E: The repository 'https://packages.microsoft.com/ubuntu/24.04/prod noble InRelease'"
        " is not signed.",
        "The public key is not available: NO_PUBKEY 0123456789ABCDEF",
        "Certificate verification failed: The certificate is NOT trusted.",
        "Failed to start mdatp.service: Unit mdatp.service not found.",
    ],
)
def test_failure_detail_keeps_useful_errors(output):
    assert failure_detail(failed(output)) == output


def test_failure_detail_redacts_before_truncating():
    # Truncating first would cut the secret at each position in turn and leave a
    # part that is too short for the pattern.
    for offset in range(1, len(FAKE_BASE64) + 5):
        output = f"start {FAKE_BASE64} " + "x" * (DETAIL_LIMIT - offset)
        detail = failure_detail(failed(output))
        assert len(detail) <= DETAIL_LIMIT + len("...")
        assert not any(FAKE_BASE64[i : i + 4] in detail for i in range(len(FAKE_BASE64) - 3))


def test_failure_detail_keeps_the_end_of_long_output():
    detail = failure_detail(failed("first " + "word " * DETAIL_LIMIT + "last"))
    assert detail.startswith("...")
    assert detail.endswith("word last")
    assert len(detail) == DETAIL_LIMIT + len("...")


def test_failure_detail_is_one_printable_line():
    output = "one\r\ntwo\rthree\tfour\x00\x1b[31m five\x1b[0m\x85six\u2028seven\u202e\x07"
    assert failure_detail(failed(output)) == "one two three four five six seven"


def test_failure_detail_control_characters_do_not_hide_secrets():
    assert failure_detail(failed("pass\x1b[0mwo\x00rd=fake")) == "password [redacted]"
    assert failure_detail(failed(f"id {FAKE_GUID[:9]}\u200b{FAKE_GUID[9:]}")) == "id [redacted]"
