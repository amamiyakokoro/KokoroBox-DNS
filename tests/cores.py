"""Synthetic archive contents only. Never run or fetch a core."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))
import verify_cores as cores


class CoreLock(unittest.TestCase):
    def setUp(self):
        (ROOT / "target").mkdir(exist_ok=True)
        folder = tempfile.TemporaryDirectory(dir=ROOT / "target")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.path = self.root / "archive"
        self.data = b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00fixture"

    def make(self, key, unsafe=False):
        if key == "mosdns":
            with zipfile.ZipFile(self.path, "w") as archive:
                info = zipfile.ZipInfo("mosdns")
                info.external_attr = (0o120777 if unsafe else 0o100755) << 16
                archive.writestr(info, self.data)
        else:
            with tarfile.open(self.path, "w:gz") as archive:
                info = tarfile.TarInfo("./AdGuardHome/AdGuardHome")
                info.size = len(self.data)
                if unsafe:
                    info.type = tarfile.SYMTYPE
                archive.addfile(info, io.BytesIO(self.data))
        raw = self.path.read_bytes()
        return dict(size=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                    binary_sha256=hashlib.sha256(self.data).hexdigest())

    def test_strict_archive_and_elf(self):
        for key in cores.PROJECTS:
            asset = self.make(key)
            self.assertEqual(cores.verify(key, "linux-amd64", self.path, asset), self.data)
            for bad in [dict(asset, size=asset["size"] + 1), dict(asset, sha256="0"*64),
                        dict(asset, binary_sha256="1"*64)]:
                with self.assertRaises(ValueError):
                    cores.verify(key, "linux-amd64", self.path, bad)
            with self.assertRaises(ValueError):
                cores.verify(key, "linux-arm64", self.path, asset)
            with self.assertRaises(ValueError):
                cores.verify(key, "linux-amd64", self.path, self.make(key, unsafe=True))

    def test_lock_rejects_floating_versions_or_other_sources(self):
        path = self.root / "bad.json"
        for field, value in [("repository", "other/mosdns"), ("version", "latest"),
                             ("version", "v9.9.9"), ("commit", "main"), ("role", "optional")]:
            pins = cores.load()
            pins["mosdns"][field] = value
            path.write_text(json.dumps(pins))
            with self.assertRaises(ValueError):
                cores.load(path)
        for field, value in [("url", "https://example.test/main"), ("size", 0), ("sha256", "bad")]:
            pins = cores.load()
            pins["adguardhome"]["source_archive"][field] = value
            path.write_text(json.dumps(pins))
            with self.assertRaises(ValueError):
                cores.load(path)
        path.write_text('{"mosdns":{}, "mosdns":{}}')
        with self.assertRaises(ValueError):
            cores.load(path)

    def test_offline_compare_and_no_overwrite(self):
        import shutil
        script = self.root / "verify_cores.py"
        shutil.copyfile(cores.__file__, script)
        pins = cores.load()
        pins["mosdns"]["assets"]["linux-amd64"].update(self.make("mosdns"))
        (self.root / "cores.lock.json").write_text(json.dumps(pins))
        exe = self.root / "not-executable"
        cmd = [sys.executable, "-B", script, "mosdns", "linux-amd64", self.path]
        def check(option, success):
            result = subprocess.run([*cmd, option, exe], capture_output=True)
            self.assertEqual(result.returncode == 0, success, result.stderr)
        check("--stage", True)
        check("--compare", True)
        exe.write_bytes(self.data[:-1] + b"x")
        check("--stage", False)
        check("--compare", False)
        exe.unlink()
        exe.symlink_to(self.path)
        check("--compare", False)


if __name__ == "__main__":
    unittest.main()
