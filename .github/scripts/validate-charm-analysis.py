#!/usr/bin/env python3
"""Reject Charmcraft analysis failures while handling its cross-base pip check."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main() -> None:
    """Validate machine-readable Charmcraft analysis output."""
    if len(sys.argv) != 2:
        raise SystemExit("usage: validate-charm-analysis.py <analysis.json>")
    results = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    failures = []
    for result in results:
        check = result["name"]
        outcome = result["result"]
        if check == "pip-check" and outcome == "warning":
            # Charmcraft 4 uses its host interpreter to inspect the packed venv.
            # A Python 3.10/3.14 venv analyzed on the 24.04/Python 3.12 runner
            # therefore reports a warning despite being valid on its base.
            continue
        if check == "framework" and outcome == "unknown":
            # Charmcraft 4 expects ops at venv/ops, while the uv plugin installs
            # it under site-packages. Entrypoint and packing checks remain hard.
            continue
        if check == "ops-main-call" and outcome == "nonapplicable":
            continue
        if outcome in {"error", "fatal", "warning"}:
            failures.append(f"{check}: {result.get('text') or outcome}")
    if failures:
        raise SystemExit("Charmcraft analysis failed:\n" + "\n".join(failures))


if __name__ == "__main__":
    main()
