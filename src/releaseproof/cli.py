"""Command-line interface for ReleaseProof Lite."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import generate_manifest, verify_manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate and verify release evidence.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    generate = subparsers.add_parser("generate")
    generate.add_argument("root", type=Path)
    generate.add_argument("--output", type=Path, default=Path("releaseproof.json"))
    verify = subparsers.add_parser("verify")
    verify.add_argument("manifest", type=Path)
    verify.add_argument("--root", type=Path, default=Path("."))
    verify.add_argument("--sbom", type=Path)
    verify.add_argument("--provenance", type=Path)
    verify.add_argument("--require-sbom", action="store_true")
    verify.add_argument("--require-provenance", action="store_true")
    verify.add_argument("--output", type=Path)
    args = parser.parse_args(argv)

    try:
        if args.command == "generate":
            result = generate_manifest(args.root, args.output)
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
            print(f"Wrote {len(result['artifacts'])} artifact(s) to {args.output}")
            return 0
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        result = verify_manifest(
            manifest,
            args.root,
            args.sbom,
            args.provenance,
            args.require_sbom,
            args.require_provenance,
        )
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"releaseproof: {error}", file=sys.stderr)
        return 2

    rendered = json.dumps(result, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

