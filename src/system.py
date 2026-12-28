"""Command and file-system boundaries for the machine workload."""

from __future__ import annotations

import logging
import os
import re
import subprocess
import tempfile
import time
from collections.abc import Callable, Sequence
from pathlib import Path

DETAIL_LIMIT = 500
REDACTED = "[redacted]"
ANSI_SEQUENCE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
# Applied in order. run() doesn't know the secret values, so these rules prefer
# removing harmless text to keeping a secret.
REDACTIONS = tuple(
    (re.compile(pattern, re.IGNORECASE), replacement)
    for pattern, replacement in (
        # PEM blocks, including unterminated ones.
        (r"-----BEGIN (?s:.*?)(?:-----END [^-\n]*-----|\Z)", REDACTED),
        # A JSON object and everything after it, such as an onboarding package.
        (r"\{\s*\\*[\"'](?s:.*)", REDACTED),
        # URLs, except plain ones on the public package hosts.
        (
            r"(?<![a-z0-9+.-])"
            r"(?!https?://(?:packages\.microsoft|[a-z]+\.ubuntu)\.com(?:/[\w.~+/-]*)?(?:[\s'\"]|\Z))"
            r"[a-z0-9+.-]+://\S+",
            REDACTED,
        ),
        # user:password@host without a scheme.
        (r"(?<!\S)\S+@\S+", REDACTED),
        # The rest of a line after a word that introduces a secret or tenant data.
        (
            r"(pass(?:word|wd|phrase|code)|pwd|secret|token|credential|authorization|bearer"
            r"|proxy|tenant|organi[sz]ation|(?:org|machine|device|group)[ _-]?(?:gu)?id).*",
            rf"\1 {REDACTED}",
        ),
        # The rest of a line after a more common word used as a key, as in key=value.
        (
            r"(key|cert(?:ificate)?|sig(?:nature|cer)?|thumbprint|user(?:name)?|onboardinginfo)"
            r"\\*[\"']?\s*[:=].*",
            rf"\1 {REDACTED}",
        ),
        # host:port, "host port N" and IPv4 addresses, which can be a proxy.
        (r"(?<![\w.-])[\w.-]+\.[\w-]+(?::|\s+port\s+)\d+", REDACTED),
        (r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?!\w)", REDACTED),
        # JSON web tokens, whose parts can be too short for the last rule.
        (r"\beyJ[\w-]+(?:\.[\w-]*)*", REDACTED),
        (r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", REDACTED),
        # Long hex or base64. Lowercase-only runs are kept because most are paths.
        (
            r"(?<![\w+/=%\\-])(?=[\w+/=%\\-]*(?-i:[0-9A-Z]))[\w+/=%\\-]{24,}",
            REDACTED,
        ),
    )
)

logger = logging.getLogger(__name__)


class CommandError(RuntimeError):
    """A command failed with safely redacted context."""


class TransientCommandError(CommandError):
    """A command failed in a way that should be retried."""


def failure_detail(result: subprocess.CompletedProcess[str]) -> str:
    """Return the end of a command's error output as one redacted, bounded log line."""
    output = result.stderr if result.stderr.strip() else result.stdout
    # Clean up first, so that control characters can't hide a secret from the
    # patterns, and truncate last, so that a secret can't be cut into a part that
    # no pattern matches.
    text = "\n".join(
        "".join(
            " " if character.isspace() else character
            for character in line
            if character.isprintable() or character.isspace()
        )
        for line in ANSI_SEQUENCE.sub("", output).splitlines()
    )
    for pattern, replacement in REDACTIONS:
        text = pattern.sub(replacement, text)
    text = " ".join(text.split())
    if len(text) > DETAIL_LIMIT:
        text = f"...{text[-DETAIL_LIMIT:]}"
    return text or "no output"


def run(
    command: Sequence[str],
    *,
    check: bool = True,
    timeout: int = 300,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a command without a shell and return its sanitized output."""
    try:
        result = subprocess.run(
            list(command),
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise TransientCommandError(f"command could not complete: {command[0]}") from error
    if check and result.returncode != 0:
        # Log only the binary, because arguments can hold configuration values.
        logger.warning(
            "%s exited with status %s: %s",
            command[0],
            result.returncode,
            failure_detail(result),
        )
        combined = f"{result.stdout}\n{result.stderr}".lower()
        if any(
            marker in combined
            for marker in (
                "could not get lock",
                "temporarily unavailable",
                "resource unavailable",
                "connection timed out",
                "temporary failure resolving",
                "could not resolve host",
                "failed to fetch",
                "connection reset",
            )
        ):
            raise TransientCommandError(f"temporary failure while running {command[0]}")
        raise CommandError(f"{command[0]} exited with status {result.returncode}")
    return result


def retry(
    operation: Callable[[], object],
    *,
    attempts: int = 3,
    delay: int = 5,
) -> object:
    """Retry a transient host operation with a bounded backoff."""
    for attempt in range(attempts):
        try:
            return operation()
        except TransientCommandError:
            if attempt == attempts - 1:
                raise
            time.sleep(delay * (attempt + 1))
    raise AssertionError("unreachable")


def atomic_write(
    path: Path,
    content: str,
    *,
    mode: int = 0o644,
    owner: int | None = None,
    group: int | None = None,
) -> bool:
    """Atomically replace a file only when its content changed."""
    if path.exists() and path.read_text(encoding="utf-8") == content:
        os.chmod(path, mode)
        if owner is not None and group is not None:
            os.chown(path, owner, group)
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, mode)
        if owner is not None and group is not None:
            os.fchown(descriptor, owner, group)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()
    return True


def remove_if_present(path: Path) -> bool:
    """Remove one file if it exists."""
    try:
        path.unlink()
        return True
    except FileNotFoundError:
        return False
