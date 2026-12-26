"""Offline refusal checks for the Linux runner. Never invoke Docker or the cores."""
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "tests/linux_arm64.sh"
MOSDNS = ROOT / "target/verified-releases/v5.3.4-mosdns-linux-arm64.zip"
AGH = ROOT / "target/verified-releases/v1.0.3-AdGuardHome_linux_arm64.tar.gz"


class Releases(unittest.TestCase):
    def setUp(self):
        target = ROOT / "target"
        target.mkdir(exist_ok=True)
        tmp = tempfile.TemporaryDirectory(dir=target)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        # Isolate the runner's relative --cached paths from real downloads.
        (self.root / "Cargo.lock").touch()
        (self.root / "tests").mkdir()
        (self.root / "tests/trusted.py").touch()
        self.cache = self.root / "target/verified-releases"
        self.cache.mkdir(parents=True)

    def verify(self, first, *extra, error=None):
        proc = subprocess.run(["bash", RUNNER, first, "--verify-only", *extra],
                              cwd=self.root, capture_output=True, timeout=10)
        self.assertFalse(list(self.cache.parent.glob("p0-linux.*")))
        if error is None:
            self.assertEqual(proc.returncode, 0, proc.stderr)
        else:
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(error, proc.stderr)

    def test_missing_empty_and_symlink(self):
        self.verify("--cached", error=b"regular local")
        self.verify("--cached", "", error=b"Usage")
        (self.cache / MOSDNS.name).symlink_to(self.root / "Cargo.lock")
        self.verify("--cached", error=b"regular local")

    def invalid_bytes(self, archive, size, error, *args):
        for length in (size - 1, size, size + 1):
            with self.subTest(length=length):
                with (self.cache / archive.name).open("wb") as f:
                    f.truncate(length)
                self.verify(*args, error=error)

    def test_invalid_mosdns(self):
        self.invalid_bytes(MOSDNS, 6_591_859, b"official MosDNS", "--cached")

    @unittest.skipUnless(MOSDNS.is_file(), "needs the local MosDNS release")
    def test_optional_agh(self):
        self.verify(MOSDNS)
        self.verify(MOSDNS, "--cached", error=b"regular local")
        self.invalid_bytes(AGH, 11_733_598, b"official AdGuard", MOSDNS, "--cached")
        if AGH.is_file():
            self.verify(MOSDNS, AGH)


if __name__ == "__main__":
    unittest.main()
