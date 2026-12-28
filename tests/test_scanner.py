import tempfile
import unittest
from pathlib import Path

from env_audit.scanner import parse_env_file, run_audit


class TestEnvAudit(unittest.TestCase):
    def test_parse_and_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text("DATABASE_URL=postgres://localhost/db\nLOCAL_ONLY=1\n")
            (root / ".env.example").write_text("DATABASE_URL=\nAPI_KEY=\n")
            (root / "app.py").write_text("import os\nk = os.getenv('SECRET_TOKEN')\n")

            parsed = parse_env_file(root / ".env")
            self.assertEqual(parsed["LOCAL_ONLY"], "1")

            report = run_audit(root)
            self.assertEqual(report["missing_in_env"], ["API_KEY", "SECRET_TOKEN"])
            self.assertEqual(report["undocumented_in_example"], ["LOCAL_ONLY", "SECRET_TOKEN"])
            self.assertEqual(report["secret_leaks"], [])

    def test_secret_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_key = "ghp_" + "A" * 24
            (root / ".env.example").write_text(f"TOKEN={fake_key}\n")
            report = run_audit(root)
            self.assertEqual(len(report["secret_leaks"]), 1)
            self.assertEqual(report["secret_leaks"][0]["type"], "GitHub Token")


if __name__ == "__main__":
    unittest.main()
