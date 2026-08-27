# Example release flow

Place release artifacts in a directory, then run:

```bash
releaseproof generate ./release --output releaseproof.json
releaseproof verify releaseproof.json --root ./release
```

Add `--sbom sbom.spdx.json --require-sbom` and `--provenance provenance.json --require-provenance` when those evidence files are part of the release process.

