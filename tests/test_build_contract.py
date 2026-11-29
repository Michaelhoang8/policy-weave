import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from weave import build


class BuildContractTests(unittest.TestCase):
    def test_go_only_edit_and_binary_corruption_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "internal").mkdir()
            (root / "cmd").mkdir()
            (root / ".runtime").mkdir()
            for name, value in [
                ("go.mod", "module fixture"),
                ("go.sum", "sum"),
                ("internal/contract.go", "package fixture"),
                ("internal/guardrails.rego", "package unchanged"),
            ]:
                (root / name).write_text(value, encoding="utf-8")
            binary = root / ".runtime/owned-binary"
            binary.write_bytes(b"controlled build fixture")
            with patch.object(build, "ROOT", root):
                source = build.source_identity()
                (root / ".runtime/build.json").write_text(
                    json.dumps(
                        {
                            "source": source,
                            "binary_sha256": hashlib.sha256(
                                binary.read_bytes()
                            ).hexdigest(),
                        }
                    ),
                    encoding="utf-8",
                )
                self.assertEqual(build.verify_binary(binary), source["sha256"])
                (root / "internal/contract.go").write_text(
                    "package changed", encoding="utf-8"
                )
                with self.assertRaises(ValueError):
                    build.verify_binary(binary)
                (root / "internal/contract.go").write_text(
                    "package fixture", encoding="utf-8"
                )
                binary.write_bytes(b"corrupt build fixture")
                with self.assertRaises(ValueError):
                    build.verify_binary(binary)
