"""Release artifact integrity and evidence verification."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

IGNORED = {".git", "__pycache__", ".venv", "node_modules"}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _files(root: Path, excluded: set[Path]) -> Iterable[Path]:
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if any(part in IGNORED for part in relative.parts):
            continue
        if path.is_symlink():
            raise ValueError(f"symbolic links are not supported: {relative.as_posix()}")
        if path.is_file() and path.resolve() not in excluded:
            yield path


def generate_manifest(root: Path, output: Path | None = None) -> dict[str, Any]:
    """Generate a checksum manifest for release artifacts."""
    root = root.resolve()
    if not root.is_dir():
        raise ValueError(f"{root} is not a release directory")
    excluded = {output.resolve()} if output else set()
    artifacts = [
        {
            "path": path.relative_to(root).as_posix(),
            "size": path.stat().st_size,
            "sha256": sha256(path),
        }
        for path in _files(root, excluded)
    ]
    if not artifacts:
        raise ValueError("release directory contains no artifacts")
    return {
        "schema_version": 1,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "release_root": root.name,
        "artifacts": artifacts,
    }


def _sbom_evidence(sbom: Any) -> tuple[set[str], set[str]]:
    names: set[str] = set()
    digests: set[str] = set()

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                lower = key.lower()
                if lower in {"filename", "name", "path"} and isinstance(child, str):
                    names.add(child)
                if lower in {"sha256", "checksumvalue", "hash"} and isinstance(
                    child, str
                ):
                    digests.add(child.lower())
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(sbom)
    return names, digests


def _provenance_subjects(provenance: Any) -> dict[str, str]:
    subjects = provenance.get("subject", []) if isinstance(provenance, dict) else []
    result = {}
    for subject in subjects:
        if not isinstance(subject, dict):
            continue
        digest = subject.get("digest", {})
        if (
            isinstance(subject.get("name"), str)
            and isinstance(digest, dict)
            and isinstance(digest.get("sha256"), str)
        ):
            result[subject["name"]] = digest["sha256"].lower()
    return result


def verify_manifest(
    manifest: dict[str, Any],
    root: Path,
    sbom_path: Path | None = None,
    provenance_path: Path | None = None,
    require_sbom: bool = False,
    require_provenance: bool = False,
) -> dict[str, Any]:
    """Verify artifacts and optionally cross-check SBOM/provenance evidence."""
    findings: list[dict[str, str]] = []
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list):
        raise TypeError("manifest must contain an artifacts list")

    sbom_names: set[str] = set()
    sbom_digests: set[str] = set()
    if sbom_path:
        sbom_names, sbom_digests = _sbom_evidence(
            json.loads(sbom_path.read_text(encoding="utf-8"))
        )
    elif require_sbom:
        findings.append(
            {
                "code": "RP004",
                "severity": "high",
                "message": "필수 SBOM이 제공되지 않았습니다.",
            }
        )

    provenance_subjects: dict[str, str] = {}
    if provenance_path:
        provenance_subjects = _provenance_subjects(
            json.loads(provenance_path.read_text(encoding="utf-8"))
        )
    elif require_provenance:
        findings.append(
            {
                "code": "RP005",
                "severity": "high",
                "message": "필수 Provenance가 제공되지 않았습니다.",
            }
        )

    verified = []
    seen_paths: set[str] = set()
    for artifact in artifacts:
        if (
            not isinstance(artifact, dict)
            or not isinstance(artifact.get("path"), str)
            or not isinstance(artifact.get("sha256"), str)
        ):
            findings.append(
                {
                    "code": "RP001",
                    "severity": "high",
                    "message": "산출물 항목 형식이 잘못됐습니다.",
                }
            )
            continue
        relative = artifact["path"]
        if relative in seen_paths:
            findings.append(
                {
                    "code": "RP001",
                    "severity": "high",
                    "message": f"산출물 경로가 중복됐습니다: {relative}",
                }
            )
            continue
        seen_paths.add(relative)
        if not re.fullmatch(r"[0-9a-fA-F]{64}", artifact["sha256"]):
            findings.append(
                {
                    "code": "RP001",
                    "severity": "high",
                    "message": f"SHA-256 형식이 잘못됐습니다: {relative}",
                }
            )
            continue
        path = (root / relative).resolve()
        try:
            path.relative_to(root.resolve())
        except ValueError:
            findings.append(
                {
                    "code": "RP001",
                    "severity": "high",
                    "message": f"산출물 경로가 릴리스 루트를 벗어납니다: {relative}",
                }
            )
            continue
        if not path.is_file():
            findings.append(
                {
                    "code": "RP002",
                    "severity": "high",
                    "message": f"산출물이 없습니다: {relative}",
                }
            )
            continue
        actual = sha256(path)
        expected = artifact["sha256"].lower()
        if actual != expected:
            findings.append(
                {
                    "code": "RP003",
                    "severity": "critical",
                    "message": f"체크섬이 일치하지 않습니다: {relative}",
                }
            )
            continue
        expected_size = artifact.get("size")
        if expected_size is not None and (
            not isinstance(expected_size, int)
            or isinstance(expected_size, bool)
            or expected_size < 0
        ):
            findings.append(
                {
                    "code": "RP001",
                    "severity": "high",
                    "message": f"산출물 크기 형식이 잘못됐습니다: {relative}",
                }
            )
            continue
        if expected_size is not None and path.stat().st_size != expected_size:
            findings.append(
                {
                    "code": "RP008",
                    "severity": "high",
                    "message": f"산출물 크기가 일치하지 않습니다: {relative}",
                }
            )
            continue
        verified.append(relative)
        if (
            sbom_path
            and relative not in sbom_names
            and path.name not in sbom_names
            and actual not in sbom_digests
        ):
            findings.append(
                {
                    "code": "RP006",
                    "severity": "medium",
                    "message": f"SBOM에서 산출물을 찾을 수 없습니다: {relative}",
                }
            )
        if provenance_path:
            provenance_digest = provenance_subjects.get(
                relative
            ) or provenance_subjects.get(path.name)
            if provenance_digest != actual:
                findings.append(
                    {
                        "code": "RP007",
                        "severity": "high",
                        "message": f"Provenance subject 다이제스트가 없거나 일치하지 않습니다: {relative}",
                    }
                )

    return {
        "verified": verified,
        "findings": findings,
        "ok": not findings,
        "summary": {
            "artifacts": len(artifacts),
            "verified": len(verified),
            "findings": len(findings),
        },
    }
