# ReleaseProof Lite

ReleaseProof Lite generates release checksum manifests and verifies artifacts against optional SBOM and SLSA-style provenance evidence. It is a small, dependency-free integrity gate for GitHub Actions and local release workflows.

## Run

```bash
python -m pip install -e .
releaseproof generate ./dist --output releaseproof.json
releaseproof verify releaseproof.json --root ./dist
releaseproof verify releaseproof.json --root ./dist \
  --sbom sbom.spdx.json --require-sbom \
  --provenance provenance.json --require-provenance
```

## Checks

- Artifact paths stay inside the release root
- Files exist and match the recorded SHA-256
- SBOM evidence mentions each artifact by name or digest
- Provenance subjects contain the expected SHA-256
- Required evidence is present

This “Lite” implementation validates evidence structure and digest relationships. It does not verify Sigstore identities, transparency-log inclusion, certificate chains, or a full SPDX/CycloneDX schema. Use dedicated Sigstore and SBOM validators alongside it for high-assurance releases.

## Development

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
```

## License

MIT
