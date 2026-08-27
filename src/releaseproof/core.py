"""Release artifact integrity and evidence verification."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


IGNORED = {".git", "__pycache__", ".venv", "node_modules"}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _files(root: Path, excluded: set[Path]) -> Iterable[Path]:
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.resolve() not in excluded and not any(part in IGNORED for part in path.relative_to(root).parts):
            yield path


def generate_manifest(root: Path, output: Path | None = None) -> dict[str, Any]:
    """Generate a checksum manifest for release artifacts."""
    root = root.resolve()
    excluded = {output.resolve()} if output else set()
    artifacts = [
        {"path": path.relative_to(root).as_posix(), "size": path.stat().st_size, "sha256": sha256(path)}
        for path in _files(root, excluded)
    ]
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
                if lower in {"sha256", "checksumvalue", "hash"} and isinstance(child, str):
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
        if isinstance(subject.get("name"), str) and isinstance(digest, dict) and isinstance(digest.get("sha256"), str):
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
        raise ValueError("manifest must contain an artifacts list")

    sbom_names: set[str] = set()
    sbom_digests: set[str] = set()
    if sbom_path:
        sbom_names, sbom_digests = _sbom_evidence(json.loads(sbom_path.read_text(encoding="utf-8")))
    elif require_sbom:
        findings.append({"code": "RP004", "severity": "high", "message": "An SBOM is required but was not provided."})

    provenance_subjects: dict[str, str] = {}
    if provenance_path:
        provenance_subjects = _provenance_subjects(json.loads(provenance_path.read_text(encoding="utf-8")))
    elif require_provenance:
        findings.append({"code": "RP005", "severity": "high", "message": "Provenance is required but was not provided."})

    verified = []
    for artifact in artifacts:
        if not isinstance(artifact, dict) or not isinstance(artifact.get("path"), str) or not isinstance(artifact.get("sha256"), str):
            findings.append({"code": "RP001", "severity": "high", "message": "An artifact entry is malformed."})
            continue
        relative = artifact["path"]
        path = (root / relative).resolve()
        try:
            path.relative_to(root.resolve())
        except ValueError:
            findings.append({"code": "RP001", "severity": "high", "message": f"Artifact escapes release root: {relative}"})
            continue
        if not path.is_file():
            findings.append({"code": "RP002", "severity": "high", "message": f"Artifact is missing: {relative}"})
            continue
        actual = sha256(path)
        expected = artifact["sha256"].lower()
        if actual != expected:
            findings.append({"code": "RP003", "severity": "critical", "message": f"Checksum mismatch: {relative}"})
            continue
        verified.append(relative)
        if sbom_path and relative not in sbom_names and path.name not in sbom_names and actual not in sbom_digests:
            findings.append({"code": "RP006", "severity": "medium", "message": f"Artifact is not referenced by the SBOM: {relative}"})
        if provenance_path:
            provenance_digest = provenance_subjects.get(relative) or provenance_subjects.get(path.name)
            if provenance_digest != actual:
                findings.append({"code": "RP007", "severity": "high", "message": f"Provenance subject digest missing or mismatched: {relative}"})

    return {
        "verified": verified,
        "findings": findings,
        "ok": not findings,
        "summary": {"artifacts": len(artifacts), "verified": len(verified), "findings": len(findings)},
    }

