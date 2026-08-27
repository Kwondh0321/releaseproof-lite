import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from releaseproof.cli import main
from releaseproof.core import generate_manifest, verify_manifest


class ReleaseProofTests(unittest.TestCase):
    def test_generate_and_verify(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifact = root / "app.bin"
            artifact.write_bytes(b"release artifact")
            manifest = generate_manifest(root)
            result = verify_manifest(manifest, root)
            self.assertTrue(result["ok"])
            artifact.write_bytes(b"tampered")
            result = verify_manifest(manifest, root)
            self.assertEqual("RP003", result["findings"][0]["code"])

    def test_cross_checks_sbom_and_provenance(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifact = root / "app.bin"
            artifact.write_bytes(b"artifact")
            digest = hashlib.sha256(b"artifact").hexdigest()
            manifest = generate_manifest(root)
            sbom = root / "sbom.json"
            sbom.write_text(
                json.dumps({"files": [{"fileName": "app.bin", "sha256": digest}]}),
                encoding="utf-8",
            )
            provenance = root / "provenance.json"
            provenance.write_text(
                json.dumps(
                    {"subject": [{"name": "app.bin", "digest": {"sha256": digest}}]}
                ),
                encoding="utf-8",
            )
            result = verify_manifest(manifest, root, sbom, provenance)
            self.assertTrue(result["ok"])

    def test_cli_required_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "app.bin").write_bytes(b"artifact")
            manifest_path = root / "manifest.json"
            manifest_path.write_text(
                json.dumps(generate_manifest(root, manifest_path)), encoding="utf-8"
            )
            self.assertEqual(
                1,
                main(
                    [
                        "verify",
                        str(manifest_path),
                        "--root",
                        str(root),
                        "--require-sbom",
                    ]
                ),
            )

    def test_rejects_empty_release_and_malformed_manifest_entries(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaises(ValueError):
                generate_manifest(root)
            (root / "app.bin").write_bytes(b"artifact")
            malformed = {"artifacts": [{"path": "app.bin", "sha256": "not-a-digest"}]}
            result = verify_manifest(malformed, root)
            self.assertFalse(result["ok"])
            self.assertEqual("RP001", result["findings"][0]["code"])


if __name__ == "__main__":
    unittest.main()
