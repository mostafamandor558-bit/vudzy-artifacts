#!/usr/bin/env python3
"""Validate a single release-asset workflow dispatch without checking unrelated releases."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import zipfile
from pathlib import Path

TAG_RE = re.compile(r"^(?P<app>[a-z][a-z0-9-]*)-vc(?P<vc>[0-9]+)$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def fail(message: str) -> int:
    print(f"ERROR: {message}", file=sys.stderr)
    return 1


def check_candidate_apk(path: Path) -> int:
    try:
        with zipfile.ZipFile(path) as apk:
            abis = {
                part[1]
                for name in apk.namelist()
                if (part := name.split("/")) and len(part) >= 3 and part[0] == "lib" and part[1]
            }
    except (OSError, zipfile.BadZipFile) as exc:
        return fail(f"candidate APK is not a readable ZIP: {exc}")
    if "x86_64" in abis:
        return fail(f"candidate APK includes forbidden lib/x86_64: {path}")
    other = sorted(abis - {"arm64-v8a"})
    if other:
        return fail(f"candidate APK includes non-arm64 native ABIs: {', '.join(other)}")
    print(f"Candidate APK ABI check passed: {path}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-apk", type=Path, help="check only this unpublished APK's native ABIs")
    args = parser.parse_args()
    if args.candidate_apk:
        return check_candidate_apk(args.candidate_apk)

    tag = os.environ.get("TAG", "")
    asset_name = os.environ.get("ASSET_NAME", "")
    parts_value = os.environ.get("PARTS", "")
    expected_size = os.environ.get("EXPECTED_SIZE", "")
    expected_sha256 = os.environ.get("EXPECTED_SHA256", "")

    match = TAG_RE.fullmatch(tag)
    if not match:
        return fail("tag must be <app>-vc<number>")
    app = match.group("app")
    target_vc = int(match.group("vc"))

    if not asset_name or Path(asset_name).name != asset_name or ".." in asset_name:
        return fail("asset_name must be a safe filename without a path")
    suffix = Path(asset_name).suffix.lower()
    if suffix not in {".apk", ".vdp"}:
        return fail("asset_name must end in .apk or .vdp")
    if app not in asset_name.lower():
        return fail("asset_name does not identify the app named by tag")
    if suffix == ".apk":
        if not re.search(rf"(?:^|[^a-z0-9])vc{target_vc}(?:[^0-9]|$)", asset_name, re.IGNORECASE):
            return fail("APK asset_name must include the target version code from tag")
    else:
        base_match = re.search(r"from-vc([0-9]+)", asset_name, re.IGNORECASE)
        if not base_match or int(base_match.group(1)) >= target_vc:
            return fail("delta asset_name must identify a lower from-vc base")

    try:
        size = int(expected_size)
    except ValueError:
        return fail("expected_size must be a positive integer")
    if size <= 0:
        return fail("expected_size must be a positive integer")
    if not SHA256_RE.fullmatch(expected_sha256):
        return fail("expected_sha256 must be a lowercase SHA-256 digest")

    manifest_paths = [Path(f"{app}-latest.json"), Path("mirror") / f"{app}-latest.json"]
    for manifest_path in manifest_paths:
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return fail(f"cannot read target manifest {manifest_path}: {exc}")
        if not isinstance(manifest, dict) or manifest.get("app") != app:
            return fail(f"target manifest {manifest_path} does not identify app {app}")

    raw_parts = parts_value.split(",")
    if not raw_parts or any(not part for part in raw_parts):
        return fail("parts must be a non-empty comma-separated list")
    if len(raw_parts) != len(set(raw_parts)):
        return fail("parts must not contain duplicates")
    for raw_part in raw_parts:
        part = Path(raw_part)
        if part.is_absolute() or not part.parts or part.parts[0] != "ci" or ".." in part.parts or "." in part.parts:
            return fail(f"source path must stay inside ci/: {raw_part}")
        if app not in part.name.lower():
            return fail(f"source path does not identify app {app}: {raw_part}")
        if part.is_symlink() or not part.is_file():
            return fail(f"source path is missing or is not a regular file: {raw_part}")

    print(
        f"Release dispatch preflight passed for {app} vc{target_vc}: "
        f"{asset_name}, {len(raw_parts)} source part(s); root and mirror manifest app labels match."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
