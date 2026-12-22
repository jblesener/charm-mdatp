#!/usr/bin/env python3
"""Verify that local charm artifacts match a Charmhub channel."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import time
import urllib.error
import urllib.request
from pathlib import Path


def artifact_target(path: Path) -> tuple[str, str]:
    """Return the Ubuntu channel and architecture encoded in an artifact name."""
    match = re.fullmatch(
        r".+_ubuntu-(?P<channel>\d+\.\d+)-(?P<architecture>[^/]+)\.charm",
        path.name,
    )
    if match is None:
        raise SystemExit(f"Cannot determine base and architecture from {path}")
    return match.group("channel"), match.group("architecture")


def channel_hashes(charm: str, channel: str) -> dict[tuple[str, str], str]:
    """Fetch artifact hashes for the requested Charmhub channel."""
    track, risk = channel.split("/", 1)
    url = f"https://api.charmhub.io/v2/charms/info/{charm}?fields=channel-map"
    with urllib.request.urlopen(url, timeout=30) as response:
        channel_map = json.load(response)["channel-map"]

    return {
        (base["channel"], base["architecture"]): item["revision"]["download"]["hash-sha-256"]
        for item in channel_map
        if item["channel"]["track"] == track and item["channel"]["risk"] == risk
        if (base := item["channel"]["base"])["name"] == "ubuntu"
    }


def main() -> None:
    """Verify all requested artifacts against Charmhub."""
    parser = argparse.ArgumentParser()
    parser.add_argument("artifacts", nargs="+", type=Path)
    parser.add_argument("--charm", required=True)
    parser.add_argument("--channel", default="latest/edge")
    args = parser.parse_args()

    expected = {
        artifact_target(path): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in args.artifacts
    }
    if len(expected) != len(args.artifacts):
        raise SystemExit("Artifact names contain duplicate base and architecture targets")

    for attempt in range(1, 7):
        try:
            actual = channel_hashes(args.charm, args.channel)
        except (OSError, ValueError, KeyError, urllib.error.URLError) as error:
            if attempt == 6:
                raise SystemExit(f"Could not read Charmhub release metadata: {error}") from error
        else:
            mismatches = [
                f"{channel}/{architecture}: local={digest}, "
                f"Charmhub={actual.get((channel, architecture), 'missing')}"
                for (channel, architecture), digest in expected.items()
                if actual.get((channel, architecture)) != digest
            ]
            if not mismatches:
                print(f"All {len(expected)} artifacts match {args.charm} in {args.channel}.")
                return
            if attempt == 6:
                raise SystemExit(
                    "Charmhub release does not match the local artifacts:\n"
                    + "\n".join(mismatches)
                )
        time.sleep(10)


if __name__ == "__main__":
    main()
