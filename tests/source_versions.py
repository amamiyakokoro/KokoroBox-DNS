"""Run identical archive checks against a local or isolated Linux executable."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile


def exercise(root, cli):
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        directory = Path(tmp)
        a = b"full:name.test:@cn\r\n"
        b = b"new.test\n"

        def invoke(action, *args, data=None, reject=False):
            result = subprocess.run([cli, action, directory, *args], input=data,
                                    capture_output=True, timeout=10)
            if reject:
                assert result.returncode > 0, (action, result.returncode)
                return
            result.check_returncode()
            return json.loads(result.stdout)

        def save(raw):
            digest = sha256(raw).hexdigest()
            row = invoke("source-add", "test1", "remote", digest, data=raw)
            assert row["matched"] and row["sha256"] == digest
            return row["version"]

        normalized = sha256(a.replace(b"\r\n", b"\n")).hexdigest()
        invoke("source-add", "test1", "remote", normalized, data=a, reject=True)
        assert invoke("sources")["versions"] == []
        first, second = save(a), save(b)
        assert first != second and save(a) == first
        assert len(invoke("sources")["versions"]) == 2
        for version, rule in [(first, "full:name.test:@cn"), (second, "domain:new.test"),
                              (first, "full:name.test:@cn")]:
            assert invoke("source-show", version)["entries"] == [rule]

        for target in ("nodata", "refused", "nxdomain"):
            row = invoke("source-add", "test2", target, sha256(a).hexdigest(), data=a)
            shown = invoke("source-show", row["version"])
            assert shown["target"] == target and shown["entries"] == ["full:name.test:@cn"]

        stored = directory / f"source-{first}.kbox"
        original = stored.read_bytes()
        assert original.endswith(a)
        stored.write_bytes(original[:-len(a)] + a.replace(b"name", b"same"))
        invoke("source-show", first, reject=True)
        invoke("source-add", "test1", "remote", sha256(a).hexdigest(), data=a, reject=True)
        assert stored.read_bytes() != original
        assert invoke("source-show", second)["entries"] == ["domain:new.test"]
