#!/usr/bin/env python3
"""Track Compose image references without assuming a QA run owns new tags."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path

_IMAGE_NOT_FOUND = re.compile(r"(?:error(?: response from daemon)?:\s*)?no such (?:image|object)(?::[^\n]*)?", re.I)


def inspect_image(reference: str) -> dict[str, object] | None:
    """Return image evidence, None only for Docker's explicit not-found response."""
    result = subprocess.run(
        ["docker", "image", "inspect", reference], capture_output=True, text=True, check=False, timeout=30
    )
    if result.returncode:
        message = (result.stderr or result.stdout).strip()
        if _IMAGE_NOT_FOUND.fullmatch(message):
            return None
        raise RuntimeError(f"cannot inspect image {reference}: {message or f'exit {result.returncode}'}")
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"invalid image inspect response for {reference}") from exc
    if not isinstance(payload, list) or len(payload) != 1 or not isinstance(payload[0], dict):
        raise RuntimeError(f"unexpected image inspect response for {reference}")
    return payload[0]


def missing_images(references: list[str]) -> list[str]:
    missing = []
    for reference in sorted(set(references)):
        if not reference:
            continue
        if inspect_image(reference) is None:
            missing.append(reference)
    return missing


def compose_images(compose: list[str]) -> list[str]:
    result = subprocess.run([*compose, "config", "--images"], capture_output=True, text=True, check=True, timeout=60)
    return sorted(set(result.stdout.splitlines()))


def remove_images(references: list[str]) -> list[str]:
    """Preserve images: Docker references do not prove ownership by this QA run.

    A missing-at-baseline tag plus an image ID is not a run ownership proof: a
    different actor may have populated it. Compose image metadata also has no
    unique per-run label supplied by these callers, so deletion fails closed.
    """
    errors = []
    for reference in sorted(set(references)):
        if not reference:
            continue
        try:
            proof = inspect_image(reference)
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            errors.append(str(exc))
            continue
        if proof is None:
            continue
        print(f"[qa-image-cleanup] preserved {reference}: ownership by this QA run cannot be proven", flush=True)
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="mode", required=True)
    snapshot = subparsers.add_parser("snapshot")
    snapshot.add_argument("output", type=Path)
    snapshot.add_argument("compose", nargs=argparse.REMAINDER)
    snapshot_refs = subparsers.add_parser("snapshot-refs")
    snapshot_refs.add_argument("output", type=Path)
    snapshot_refs.add_argument("images", nargs="+")
    cleanup = subparsers.add_parser("cleanup")
    cleanup.add_argument("snapshot", type=Path)
    args = parser.parse_args()
    if args.mode == "snapshot":
        compose = args.compose[1:] if args.compose[:1] == ["--"] else args.compose
        if not compose or compose[0] != "docker":
            parser.error("snapshot expects -- docker compose ...")
        references = missing_images(compose_images(compose))
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(references, indent=2) + "\n", encoding="utf-8")
        print(f"[qa-image-cleanup] captured {len(references)} new image reference(s)", flush=True)
        return 0
    if args.mode == "snapshot-refs":
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(missing_images(args.images), indent=2) + "\n", encoding="utf-8")
        return 0
    references = json.loads(args.snapshot.read_text(encoding="utf-8"))
    if not isinstance(references, list) or not all(isinstance(item, str) for item in references):
        parser.error("image snapshot must be a JSON list of references")
    errors = remove_images(references)
    for error in errors:
        print(f"[qa-image-cleanup] {error}", flush=True)
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
