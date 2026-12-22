#!/usr/bin/env python3
"""Validate a packed charm against its expected base and architecture."""

from __future__ import annotations

import argparse
import zipfile
from pathlib import Path

import yaml


def main() -> None:
    """Validate one charm archive."""
    parser = argparse.ArgumentParser()
    parser.add_argument("charm", type=Path)
    parser.add_argument("--base", required=True)
    parser.add_argument("--architecture", required=True)
    args = parser.parse_args()

    with zipfile.ZipFile(args.charm) as archive:
        manifest = yaml.safe_load(archive.read("manifest.yaml"))
    bases = manifest.get("bases") or []
    expected_channel = args.base.removeprefix("ubuntu@")
    expected = {
        (
            item.get("name"),
            item.get("channel"),
            tuple(item.get("architectures") or []),
        )
        for item in bases
    }
    if (
        "ubuntu",
        expected_channel,
        (args.architecture,),
    ) not in expected:
        raise SystemExit(
            f"{args.charm} does not contain ubuntu/{expected_channel} "
            f"for {args.architecture}: manifest={manifest}"
        )


if __name__ == "__main__":
    main()
