#!/usr/bin/env python3
"""Read-only checks for published Vudzy APK manifests."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

REPO_OWNER = "mostafamandor558-bit"
REPO_NAME = "vudzy-artifacts"
API_ROOT = f"https://api.github.com/repos/{REPO_OWNER}/{REPO_NAME}"
HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class ValidationError(Exception):
    pass


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        raise ValidationError(f"{path}: cannot parse JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"{path}: manifest root must be an object")
    return value


def request_json(url: str) -> tuple[Any, str | None]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "vudzy-artifacts-manifest-validator",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=60) as response:
        body = response.read()
        link = response.headers.get("Link")
    try:
        return json.loads(body), link
    except json.JSONDecodeError as exc:
        raise ValidationError(f"GitHub API returned invalid JSON for {url}") from exc


def iter_release_pages() -> list[dict[str, Any]]:
    url = f"{API_ROOT}/releases?per_page=100"
    releases: list[dict[str, Any]] = []
    visited: set[str] = set()
    while url and url not in visited:
        visited.add(url)
        page, link = request_json(url)
        if not isinstance(page, list):
            raise ValidationError("GitHub releases API did not return a list")
        releases.extend(item for item in page if isinstance(item, dict))
        next_url = None
        if link:
            for part in link.split(","):
                if 'rel="next"' in part:
                    left, _, _ = part.strip().partition(";")
                    next_url = left.lstrip("<").rstrip(">")
                    break
        url = next_url
    return releases


def download(url: str, destination: Path) -> None:
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "vudzy-artifacts-manifest-validator"},
    )
    with urllib.request.urlopen(request, timeout=120) as response, destination.open("wb") as output:
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            output.write(chunk)


def apk_sha_and_abis(path: Path) -> tuple[str, set[str]]:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    try:
        with zipfile.ZipFile(path) as apk:
            abis = {
                part[1]
                for name in apk.namelist()
                if (part := name.split("/")) and len(part) >= 3 and part[0] == "lib" and part[1]
            }
    except (OSError, zipfile.BadZipFile) as exc:
        raise ValidationError(f"{path}: APK is not a readable ZIP: {exc}") from exc
    return digest.hexdigest(), abis


def manifest_asset_name(manifest: dict[str, Any]) -> str:
    for key in ("apkFile", "apk", "apkUrl"):
        value = manifest.get(key)
        if isinstance(value, str) and value:
            candidate = urllib.parse.urlparse(value).path.rsplit("/", 1)[-1]
            if candidate.lower().endswith(".apk"):
                return candidate
    raise ValidationError("manifest has no APK filename or URL")


def release_for_app(app: str, releases: list[dict[str, Any]]) -> tuple[int, dict[str, Any]]:
    pattern = re.compile(rf"^{re.escape(app)}-vc([0-9]+)$")
    candidates: list[tuple[str, int, dict[str, Any]]] = []
    for release in releases:
        tag = release.get("tag_name")
        match = pattern.fullmatch(tag) if isinstance(tag, str) else None
        if match and not release.get("draft") and not release.get("prerelease") and release.get("published_at"):
            candidates.append((str(release["published_at"]), int(match.group(1)), release))
    if not candidates:
        raise ValidationError(f"no published release found for app {app}")
    _, version_code, release = max(candidates, key=lambda row: (row[0], row[1]))
    return version_code, release


def validate_manifest(path: Path, manifest: dict[str, Any], release: dict[str, Any], release_vc: int,
                      temp_dir: Path, apk_cache: dict[tuple[str, str], tuple[str, set[str]]]) -> list[str]:
    errors: list[str] = []
    label = str(path)
    app = manifest.get("app")
    if not isinstance(app, str) or not app:
        errors.append(f"{label}: app must be a non-empty string")
        return errors

    vc = manifest.get("vc")
    if not isinstance(manifest.get("name"), str) or not manifest.get("name"):
        errors.append(f"{label}: name must be a non-empty string")
    if not isinstance(vc, int) or isinstance(vc, bool):
        errors.append(f"{label}: vc must be an integer")
    elif vc != release_vc:
        errors.append(f"{label}: vc {vc} does not match latest published release vc {release_vc}")
    version_code = manifest.get("versionCode")
    if version_code is not None and version_code != vc:
        errors.append(f"{label}: versionCode must equal vc")

    tag = manifest.get("tag")
    expected_tag = release.get("tag_name")
    if tag != expected_tag:
        errors.append(f"{label}: tag does not match latest published release")

    apk_sha = manifest.get("sha256")
    if not isinstance(apk_sha, str) or not HEX_SHA256.fullmatch(apk_sha):
        errors.append(f"{label}: sha256 must be a lowercase 64-character SHA-256")
        apk_sha = None
    apk_size = manifest.get("size")
    if not isinstance(apk_size, int) or isinstance(apk_size, bool) or apk_size <= 0:
        errors.append(f"{label}: size must be a positive integer")

    asset_name = None
    try:
        asset_name = manifest_asset_name(manifest)
    except ValidationError as exc:
        errors.append(f"{label}: {exc}")
    assets = release.get("assets")
    if not isinstance(assets, list):
        assets = []
    asset = next((item for item in assets if item.get("name") == asset_name), None)
    if not asset:
        errors.append(f"{label}: APK asset is missing from latest published release")

    if asset and apk_sha:
        asset_size = asset.get("size")
        if isinstance(apk_size, int) and asset_size != apk_size:
            errors.append(f"{label}: APK size does not match the published asset")
        digest = asset.get("digest")
        if isinstance(digest, str) and digest.startswith("sha256:"):
            published_sha = digest.split(":", 1)[1].lower()
            if published_sha != apk_sha:
                errors.append(f"{label}: APK SHA-256 does not match the published asset digest")
        else:
            key = (str(expected_tag), str(asset_name))
            if key not in apk_cache:
                url = asset.get("browser_download_url")
                if not isinstance(url, str):
                    errors.append(f"{label}: published APK has no download URL")
                else:
                    path_on_disk = temp_dir / f"{app}-{asset_name}"
                    try:
                        download(url, path_on_disk)
                        apk_cache[key] = apk_sha_and_abis(path_on_disk)
                    except (OSError, urllib.error.URLError, ValidationError) as exc:
                        errors.append(f"{label}: could not verify published APK: {exc}")
            if key in apk_cache:
                published_sha, _ = apk_cache[key]
                if published_sha != apk_sha:
                    errors.append(f"{label}: APK SHA-256 does not match the published APK bytes")

    if isinstance(apk_sha, str):
        key = (str(expected_tag), str(asset_name))
        if key in apk_cache:
            _, apk_abis = apk_cache[key]
        else:
            digest = asset.get("digest") if asset else None
            apk_abis = set()
            # The digest is enough for the release check, but ABI verification needs the actual APK.
            if asset:
                url = asset.get("browser_download_url")
                if isinstance(url, str):
                    path_on_disk = temp_dir / f"{app}-{asset_name}"
                    try:
                        download(url, path_on_disk)
                        downloaded_sha, apk_abis = apk_sha_and_abis(path_on_disk)
                        apk_cache[key] = (downloaded_sha, apk_abis)
                        if downloaded_sha != apk_sha:
                            errors.append(f"{label}: APK SHA-256 does not match the published APK bytes")
                    except (OSError, urllib.error.URLError, ValidationError) as exc:
                        errors.append(f"{label}: could not inspect published APK ABI: {exc}")
                else:
                    errors.append(f"{label}: published APK has no download URL for ABI inspection")
        if asset and key in apk_cache:
            apk_abis = apk_cache[key][1]
        else:
            apk_abis = set()
        patches = manifest.get("patches")
        if isinstance(patches, dict):
            for patch_key, patch in patches.items():
                if not isinstance(patch, dict):
                    continue
                abi = patch.get("abi")
                if not isinstance(abi, list) or any(not isinstance(item, str) for item in abi):
                    errors.append(f"{label}: patch {patch_key} abi must be a string list")
                elif set(abi) != apk_abis or len(abi) != len(set(abi)):
                    errors.append(f"{label}: patch {patch_key} abi does not match APK lib/ directories")

    patches = manifest.get("patches")
    if patches is None:
        patches = {}
    if not isinstance(patches, dict):
        errors.append(f"{label}: patches must be an object")
        patches = {}
    for key, patch in patches.items():
        if not re.fullmatch(r"[0-9]+", key):
            errors.append(f"{label}: patches key {key!r} is not numeric")
            continue
        if not isinstance(patch, dict):
            errors.append(f"{label}: patch {key} must be an object")
            continue
        required = ("url", "size", "sha256", "abi", "base_sha256", "target_sha256")
        missing = [field for field in required if field not in patch or patch[field] is None]
        if missing:
            errors.append(f"{label}: patch {key} has missing or null fields: {', '.join(missing)}")
            continue
        if "patchFrom" in patch:
            errors.append(f"{label}: patch {key} contains forbidden nested patchFrom")
        if "name" in patch and (not isinstance(patch["name"], str) or not patch["name"]):
            errors.append(f"{label}: patch {key} name must be a non-empty string when present")
        if not isinstance(patch["url"], str) or not patch["url"].startswith("https://"):
            errors.append(f"{label}: patch {key} url must be HTTPS")
        if not isinstance(patch["size"], int) or isinstance(patch["size"], bool) or patch["size"] <= 0:
            errors.append(f"{label}: patch {key} size must be a positive integer")
        for field in ("sha256", "base_sha256", "target_sha256"):
            if not isinstance(patch[field], str) or not HEX_SHA256.fullmatch(patch[field]):
                errors.append(f"{label}: patch {key} {field} must be a lowercase SHA-256")
        if apk_sha and patch["target_sha256"] != apk_sha:
            errors.append(f"{label}: patch {key} target_sha256 differs from current APK SHA-256")
        if not isinstance(patch["abi"], list) or any(not isinstance(item, str) for item in patch["abi"]):
            errors.append(f"{label}: patch {key} abi must be a string list")

    if patches:
        for field in ("patchFrom", "patchSize", "patchSha256", "patchUrl"):
            if field not in manifest or manifest[field] is None:
                errors.append(f"{label}: flat field {field} is required when patches exist")
        patch_from = manifest.get("patchFrom")
        if isinstance(patch_from, int) and not isinstance(patch_from, bool):
            patch_from = str(patch_from)
        if not isinstance(patch_from, str) or patch_from not in patches:
            errors.append(f"{label}: patchFrom must select a numeric patches entry")
        else:
            primary = patches.get(patch_from)
            if isinstance(primary, dict):
                flat_map = {"patchSize": "size", "patchSha256": "sha256", "patchUrl": "url"}
                for flat, inner in flat_map.items():
                    if manifest.get(flat) != primary.get(inner):
                        errors.append(f"{label}: flat {flat} does not match patches[{patch_from}].{inner}")
                if manifest.get("patch") is not None and primary.get("name") is not None and manifest.get("patch") != primary.get("name"):
                    errors.append(f"{label}: flat patch does not match patches[{patch_from}].name")
    elif any(manifest.get(field) is not None for field in ("patchFrom", "patchSize", "patchSha256", "patchUrl")):
        errors.append(f"{label}: flat patch fields exist but patches is empty")

    return errors


def validate_pair(root_path: Path, mirror_path: Path, root: dict[str, Any], mirror: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    label = root_path.name
    if root.get("app") != mirror.get("app") or root.get("vc") != mirror.get("vc") or root.get("tag") != mirror.get("tag"):
        errors.append(f"{label}: root and mirror app/version/tag must match")
    if root.get("sha256") != mirror.get("sha256") or root.get("patches") != mirror.get("patches"):
        errors.append(f"{label}: root and mirror APK SHA/patch maps must match")
    root_has_version_code = "versionCode" in root
    root_has_apk_file = "apkFile" in root
    if root_has_version_code != root_has_apk_file:
        errors.append(f"{label}: root apkFile and versionCode must be present together")
    if root_has_version_code:
        if root.get("versionCode") != root.get("vc"):
            errors.append(f"{label}: root versionCode must equal vc")
        if "apkFile" in mirror or "versionCode" in mirror:
            errors.append(f"mirror/{label}: path-specific root-only apkFile/versionCode must stay out of mirror")
        try:
            expected_file = manifest_asset_name(root)
            if root.get("apkFile") != expected_file:
                errors.append(f"{label}: root apkFile must match its APK asset name")
        except ValidationError as exc:
            errors.append(f"{label}: {exc}")
    elif "apkFile" in mirror or "versionCode" in mirror:
        errors.append(f"mirror/{label}: mirror must not add root-only apkFile/versionCode")
    return errors


def validate_candidate(path: Path) -> list[str]:
    try:
        _, abis = apk_sha_and_abis(path)
    except ValidationError as exc:
        return [str(exc)]
    if "x86_64" in abis:
        return [f"candidate APK includes forbidden lib/x86_64: {path}"]
    other = sorted(abis - {"arm64-v8a"})
    if other:
        return [f"candidate APK includes non-arm64 native ABIs: {', '.join(other)}"]
    return []


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."), help="repository checkout root")
    parser.add_argument("--candidate-apk", type=Path, help="optional not-yet-published APK to ABI-check")
    args = parser.parse_args()
    repo_root = args.root.resolve()
    paths = sorted(repo_root.glob("*-latest.json"))
    mirror_paths = sorted((repo_root / "mirror").glob("*-latest.json"))
    if not paths:
        print("ERROR: no root *-latest.json manifests found", file=sys.stderr)
        return 1
    root_by_name = {path.name: path for path in paths}
    mirror_by_name = {path.name: path for path in mirror_paths}
    errors: list[str] = []
    for name in sorted(set(root_by_name) ^ set(mirror_by_name)):
        errors.append(f"root/mirror manifest pair is missing: {name}")

    loaded: dict[Path, dict[str, Any]] = {}
    for path in paths + mirror_paths:
        try:
            loaded[path] = read_json(path)
        except ValidationError as exc:
            errors.append(str(exc))
    apps: dict[str, tuple[int, dict[str, Any]]] = {}
    if loaded:
        try:
            releases = iter_release_pages()
        except (OSError, urllib.error.URLError, ValidationError) as exc:
            errors.append(f"could not read published GitHub releases: {exc}")
            releases = []
        for path, manifest in loaded.items():
            app = manifest.get("app")
            if not isinstance(app, str) or not app:
                errors.append(f"{path}: app must be a non-empty string")
                continue
            if app not in apps and releases:
                try:
                    apps[app] = release_for_app(app, releases)
                except ValidationError as exc:
                    errors.append(f"{path}: {exc}")

    apk_cache: dict[tuple[str, str], tuple[str, set[str]]] = {}
    with tempfile.TemporaryDirectory(prefix="vudzy-manifest-check-") as temp_name:
        temp_dir = Path(temp_name)
        for path, manifest in loaded.items():
            app = manifest.get("app")
            if isinstance(app, str) and app in apps:
                vc, release = apps[app]
                errors.extend(validate_manifest(path, manifest, release, vc, temp_dir, apk_cache))
        for name in sorted(set(root_by_name) & set(mirror_by_name)):
            root_path = root_by_name[name]
            mirror_path = mirror_by_name[name]
            if root_path in loaded and mirror_path in loaded:
                errors.extend(validate_pair(root_path, mirror_path, loaded[root_path], loaded[mirror_path]))

    if args.candidate_apk:
        errors.extend(validate_candidate(args.candidate_apk))

    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(f"Validated {len(loaded)} latest manifests against live published releases and APK assets.")
    if args.candidate_apk:
        print(f"Candidate APK ABI check passed: {args.candidate_apk}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
