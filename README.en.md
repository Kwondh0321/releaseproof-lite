# ReleaseProof Lite

[한국어](README.md) | English | [Changelog / 변경 기록](CHANGELOG.md)

ReleaseProof Lite creates release checksum manifests and verifies artifacts against optional SBOM and SLSA-style provenance evidence.

## Install and run

```bash
git clone https://github.com/Kwondh0321/releaseproof-lite.git
cd releaseproof-lite
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
python -m pip install .
releaseproof generate ./dist --output releaseproof.json
releaseproof verify releaseproof.json --root ./dist
releaseproof verify releaseproof.json --root ./dist \
  --sbom sbom.spdx.json --require-sbom \
  --provenance provenance.json --require-provenance
```

The verifier rejects path traversal, malformed or duplicate entries, unsupported symbolic links, missing artifacts, checksum and size mismatches, missing required evidence, and unmatched SBOM or provenance subjects. An empty release directory is treated as a configuration error.

This lite verifier checks evidence structure and digest relationships. It does not validate Sigstore certificates, transparency logs, or complete SPDX/CycloneDX schemas.

## Development

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
```

Licensed under MIT.
