"""Offline packaging and workflow tests. No network, Docker or release credentials."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))
import release

HEADERS = """  Class: ELF64
  Machine: Advanced Micro Devices X86-64
  LOAD 0x000000 0x0000000000000000
  DYNAMIC 0x000030 0x0000000000000030
"""


def workflow():
    path = ROOT / ".github/workflows/release.yml"
    script = "puts JSON.generate(YAML.safe_load_file(ARGV.fetch(0)))"
    return json.loads(subprocess.check_output(["ruby", "-ryaml", "-rjson", "-e", script, path]))


class Release(unittest.TestCase):
    def setUp(self):
        # Exercise the real zip/tar ingestion and verification paths without a network.
        import io
        import zipfile
        (ROOT / "target").mkdir(exist_ok=True)
        tmp = tempfile.TemporaryDirectory(dir=ROOT / "target")
        self.addCleanup(tmp.cleanup)
        self.cache = Path(tmp.name)
        pins = release.verify_cores.load()
        for key, item in pins.items():
            (archive, asset), (snapshot, source) = release.verify_cores.inputs(key, item)
            binary = b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00" + key.encode()
            if key == "mosdns":
                with zipfile.ZipFile(self.cache / archive, "w") as z:
                    info = zipfile.ZipInfo("mosdns")
                    info.external_attr = 0o100755 << 16
                    z.writestr(info, binary)
            else:
                with tarfile.open(self.cache / archive, "w:gz") as t:
                    info = tarfile.TarInfo("./AdGuardHome/AdGuardHome")
                    info.size = len(binary)
                    t.addfile(info, io.BytesIO(binary))
            text = b"synthetic license " + key.encode()
            with tarfile.open(self.cache / snapshot, "w:gz", pax_headers={"comment":item["commit"]}) as t:
                path = item["repository"].split("/")[1] + "-" + item["commit"] + "/" + item["license_file"]
                info = tarfile.TarInfo(path)
                info.size = len(text)
                t.addfile(info, io.BytesIO(text))
            for name, pin in [(archive, asset), (snapshot, source)]:
                path = self.cache / name
                pin.update(size=path.stat().st_size, sha256=release.digest(path))
            asset["binary_sha256"] = hashlib.sha256(binary).hexdigest()
            item["license_blob"] = hashlib.sha1(b"blob %d\0" % len(text) + text).hexdigest()
        self.pins = pins
        lock = patch.object(release.verify_cores, "load", return_value=pins)
        lock.start()
        self.addCleanup(lock.stop)

    def test_no_missing_changed_or_unpinned_upstreams(self):
        cores = release.verify_cores
        files = cores.payload(self.cache)
        cores.check_payload(files)
        for key, item in self.pins.items():
            for name, _ in cores.inputs(key, item):
                p = self.cache / name
                original = p.read_bytes()
                p.unlink()
                with self.assertRaises(FileNotFoundError):
                    cores.payload(self.cache)
                p.write_bytes(b"!" + original[1:])
                with self.assertRaises(ValueError):
                    cores.payload(self.cache)
                p.write_bytes(original)
            for name in cores.members(key):
                with self.assertRaisesRegex(ValueError, "bundled"):
                    cores.check_payload({**files, name: files[name] + b"!"})
            with patch.dict(item, license_blob="a" * 40):
                with self.assertRaisesRegex(ValueError, "license"):
                    cores.payload(self.cache)
            with patch.dict(item["assets"]["linux-amd64"], binary_sha256="0" * 64):
                with self.assertRaisesRegex(ValueError, "binary digest"):
                    cores.payload(self.cache)

    def test_actions_output_matches_literal_cargo_version(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
            output = Path(tmp) / "outputs"
            sha = "a" * 40
            metadata = json.dumps({"target_directory":tmp,
                                   "packages":[{"name":release.NAME,"version":"0.1.1"}]})
            replies = [sha, metadata, HEADERS, "kokorobox-dns 0.1.1", "rustc fixture"]
            with (patch.dict(release.os.environ, GITHUB_SHA=sha, GITHUB_OUTPUT=str(output), RUNNER_TEMP=tmp),
                  patch.object(release, "output", side_effect=replies),
                  patch.object(release, "package", return_value="b"*64) as package):
                release.main()
            self.assertEqual(package.call_args.args[2:4], ("0.1.1", sha))
            self.assertEqual(output.read_text(), "tag=0.1.1\nsha256=" + "b"*64 + "\n")

    def test_elf_gate(self):
        release.check_elf(HEADERS)
        for bad in ("", HEADERS.replace("ELF64", "ELF32"), HEADERS.replace("LOAD", "NOTE"),
                    HEADERS.replace("Advanced Micro Devices X86-64", "AArch64"),
                    HEADERS + " INTERP 0x000001", HEADERS + " (NEEDED) libc.so",
                    HEADERS + " Name: GLIBC_2.34"):
            with self.assertRaises(ValueError):
                release.check_elf(bad)

    def test_package_allowlist_hashes_and_metadata(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
            base = Path(tmp)
            binary = base / "mock"
            binary.write_bytes(b"synthetic test payload")
            out = base / "dist"
            for tag, commit in [("../bad", "a"*40), ("v0.1.1", "a"*40), ("0.1.1", "abc")]:
                with self.assertRaises(ValueError):
                    release.package(binary, out, tag, commit, "fixture", self.cache)
            digest = release.package(binary, out, "0.1.1", "a"*40, "fixture", self.cache)
            copy = base / "other-name"
            copy.write_bytes(binary.read_bytes())
            self.assertEqual(release.package(copy, base/"repeat", "0.1.1", "a"*40, "fixture", self.cache),digest)
            name = "kokorobox-dns-0.1.1-linux-x86_64-musl"
            archive = out / (name + ".tar.gz")
            self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), digest)
            self.assertEqual((out / "SHA256SUMS").read_text(), f"{digest}  {archive.name}\n")
            with tarfile.open(archive) as tar:
                names = ["kokorobox-dns", "BUILDINFO", "LICENSE", "cores.lock.json", "verify_cores.py",
                         "rocky-smoke.json", "kokorobox-dns@.service", "ROCKY.md",
                         "cores/mosdns", "sources/mosdns.tar.gz", "licenses/mosdns.txt",
                         "cores/AdGuardHome", "sources/adguardhome.tar.gz", "licenses/adguardhome.txt"]
                self.assertEqual(tar.getnames(), [name + "/" + k for k in [*names, "SHA256SUMS"]])
                self.assertTrue(all(m.isfile() and m.uid == m.gid == m.mtime == 0 for m in tar))
                self.assertEqual(tar.getmember(name + "/kokorobox-dns").mode, 0o755)
                def read(key):
                    return tar.extractfile(name + "/" + key).read()
                self.assertEqual(read("kokorobox-dns"), binary.read_bytes())
                self.assertEqual(read("BUILDINFO").splitlines()[0], b"tag=0.1.1")
                self.assertIn(b"commit=" + b"a"*40, read("BUILDINFO"))
                self.assertIn(b"mosdns=bundled-v5.3.4", read("BUILDINFO"))
                self.assertIn(b"adguardhome=optional-bundled-v1.0.3", read("BUILDINFO"))
                self.assertIn(b"console=embedded", read("BUILDINFO"))
                for item in ("cores.lock.json","verify_cores.py"):
                    self.assertEqual(read(item), (ROOT/"packaging"/item).read_bytes())
                lock_hash = hashlib.sha256(read("cores.lock.json")).hexdigest().encode()
                self.assertIn(b"cores_lock_sha256=" + lock_hash, read("BUILDINFO"))
                self.assertEqual(read("SHA256SUMS").decode(), "".join(
                    f"{hashlib.sha256(read(k)).hexdigest()}  {k}\n" for k in names))

    def test_verify_reviewed_candidate_before_extraction(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
            binary = Path(tmp) / "fixture"
            binary.write_bytes(b"synthetic test payload")
            out = Path(tmp) / "out"
            version, commit = "0.1.1", "a" * 40
            digest = release.package(binary, out, version, commit, "rustc fixture", self.cache)
            archive, = out.glob("*.tar.gz")
            with patch.object(release, "output", return_value=HEADERS) as elf:
                release.verify(archive, digest, version, commit)
                self.assertEqual(elf.call_args.args[:2], ("readelf", "-WhldV"))
                self.assertFalse(elf.call_args.args[2].exists())
                for args in [("0"*64, version, commit), (digest, "0.1.2", commit),
                             (digest, version, "b"*40), ("", version, commit)]:
                    with self.assertRaises(ValueError):
                        release.verify(archive, *args)
                with patch.object(release, "resources", return_value={**release.resources(), "LICENSE":binary}):
                    with self.assertRaisesRegex(ValueError, "resource"):
                        release.verify(archive, digest, version, commit)
                elf.assert_called_once()
            with patch.object(release, "output", return_value=HEADERS + " (NEEDED) libc.so"):
                with self.assertRaisesRegex(ValueError, "static"):
                    release.verify(archive, digest, version, commit)

    def test_reject_repacked_payload_and_links_even_with_new_outer_digest(self):
        import io
        with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
            binary = Path(tmp) / "fixture"
            binary.write_bytes(b"test")
            out = Path(tmp) / "dist"
            release.package(binary, out, "0.1.1", "a"*40, "rustc fixture", self.cache)
            archive, = out.glob("*.tar.gz")
            altered = Path(tmp) / "altered.tar.gz"
            for fault in ("hash", "symlink", "extra", "mode"):
                with tarfile.open(archive) as src, tarfile.open(altered, "w:gz") as dst:
                    for item in src:
                        stream = src.extractfile(item)
                        if item.name.endswith("/kokorobox-dns"):
                            if fault == "hash":
                                stream = io.BytesIO(b"edit")
                            elif fault == "mode":
                                item.mode = 0o644
                            elif fault == "symlink":
                                item.type, item.linkname, item.size = tarfile.SYMTYPE, "other", 0
                        dst.addfile(item, stream)
                    if fault == "extra":
                        dst.addfile(tarfile.TarInfo("extra"))
                with self.assertRaisesRegex(ValueError, "hash mismatch|archive member"):
                    release.verify(altered, release.digest(altered), "0.1.1", "a"*40)

    def test_workflow_boundaries(self):
        doc = workflow()
        self.assertEqual(set(doc["on"]), {"workflow_dispatch"})
        inputs = doc["on"]["workflow_dispatch"]["inputs"]
        self.assertIs(inputs["create_draft"]["default"], False)
        self.assertIs(inputs["test_upstreams"]["default"], False)
        self.assertIs(inputs["expected_commit"]["required"], True)
        self.assertEqual(doc["permissions"], {"contents":"read"})
        jobs = doc["jobs"]
        self.assertEqual(set(jobs), {"build", "draft"})
        self.assertNotIn("permissions", jobs["build"])
        self.assertEqual(jobs["build"]["env"]["TARGET"], release.TARGET)
        self.assertEqual(jobs["draft"]["needs"], "build")
        self.assertIn("inputs.create_draft", jobs["draft"]["if"])
        self.assertIn("inputs.test_upstreams", jobs["draft"]["if"])
        steps = jobs["build"]["steps"]
        fetch, = [s for s in steps if "fetch_upstreams.py" in s.get("run","")]
        package, = [s for s in steps if s.get("id") == "package"]
        upload, = [s for s in steps if "upload-artifact" in s.get("uses","")]
        self.assertLess(steps.index(fetch), steps.index(package))
        for step in (fetch, package, upload):
            self.assertIn("inputs.test_upstreams", step["if"])
        probe, = [s for s in steps if "native_console.py --binary" in s.get("run","")]
        self.assertLess(probe["run"].index("release.py --verify"), probe["run"].index("tar -xzf"))
        self.assertEqual(probe["env"]["DIGEST"], "${{ steps.package.outputs.sha256 }}")
        self.assertIn("--network none",probe["run"])
        self.assertIn("PATH=/no-tools",probe["run"])
        self.assertIn("session.json",probe["run"])
        integration, = [s for s in steps if "test_upstreams.sh" in s.get("run","")]
        self.assertIn("inputs.test_upstreams",integration["if"])
        subprocess.run(["bash","-n",ROOT/"packaging/test_upstreams.sh"],check=True)
        for job in jobs.values():
            for step in job["steps"]:
                if "uses" in step:
                    self.assertRegex(step["uses"], r"^actions/[\w-]+@[0-9a-f]{40}$")
                if "run" in step:
                    subprocess.run(["bash", "-n"], text=True, input=step["run"], check=True)
        draft = jobs["draft"]["steps"][-1]["run"]
        self.assertIn("--draft --prerelease --verify-tag", draft)
        self.assertIn('[[ "$ref" == "$GITHUB_SHA" ]]', draft)
        self.assertNotIn("git push", draft)

    def test_upstream_test_is_opt_in_and_isolated(self):
        script = ROOT/"packaging/test_upstreams.sh"
        for env in ({},{"GITHUB_ACTIONS":"true","TEST_UPSTREAMS":"false"},{"TEST_UPSTREAMS":"true"}):
            result = subprocess.run(["/bin/bash",script,"invalid"], env={**env,"PATH":"/no-tools"})
            self.assertEqual(result.returncode,2)
        body = script.read_text()
        self.assertIn("--network none --read-only",body)
        self.assertIn("--cap-drop ALL",body)
        self.assertIn("--user 65534:65534",body)
        self.assertNotIn("curl", body)
        self.assertIn('kokorobox-dns cores/mosdns cores/AdGuardHome', body)
        self.assertIn('--bundled-agh', body)
        self.assertLess(body.index("sha256sum --check"),body.index("docker run"))
        for env in ({}, {"GITHUB_ACTIONS":"true", "TEST_UPSTREAMS":"false"}):
            r = subprocess.run([sys.executable, "-B", ROOT/"packaging/fetch_upstreams.py"],
                               cwd=ROOT, env={**env, "PATH":"/no-tools"}, capture_output=True)
            self.assertIn(b"explicitly enabled", r.stderr)
            self.assertNotEqual(r.returncode, 0)
        self.assertIn("packaging/systemd/kokorobox-dns@.service", body)
        self.assertIn('tests/service.py --core "$core"', body)
        self.assertIn("tests/cache_load.py", body)
        self.assertIn("--restart-rounds 3", body)
        self.assertNotIn("latest",body)
        self.assertNotIn("-v /",body)

    def test_dispatch_and_draft_guards_without_github(self):
        # The mock function handles every gh invocation. No CLI, token or remote.
        jobs = workflow()["jobs"]
        guard = jobs["build"]["steps"][0]["run"]
        draft = jobs["draft"]["steps"][-1]["run"]
        mock = """
gh() {
  case "$1 $2" in
    "api repos/test/repo/git/ref/tags/0.1.1") echo "$REF" ;;
    "api repos/test/repo/git/tags/$REF") echo "$PEELED" ;;
    "release create") echo DRAFT ;;
    *) return 1 ;;
  esac
}
"""
        with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
            directory = Path(tmp) / "dist"
            directory.mkdir()
            archive = directory / "kokorobox-dns-0.1.1-linux-x86_64-musl.tar.gz"
            archive.write_bytes(b"fixture")
            checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
            (directory / "SHA256SUMS").write_text(f"{checksum}  {archive.name}\n")
            sha = "a" * 40
            env = dict(PATH="/usr/bin:/bin:/sbin", GITHUB_REF="refs/heads/main", GITHUB_SHA=sha,
                       DRAFT="false", UPSTREAMS="false", EXPECTED=sha, TAG="0.1.1", DIGEST=checksum, GITHUB_REPOSITORY="test/repo",
                       REF=sha, PEELED="b"*40)
            def run(script, ok, **overrides):
                result = subprocess.run(["/bin/bash", "--noprofile", "--norc"], input=mock + script,
                                        text=True, capture_output=True, cwd=tmp, env={**env, **overrides})
                self.assertEqual(result.returncode == 0, ok, result.stderr)
                self.assertEqual("DRAFT" in result.stdout, script == draft and ok)
            run(guard, True)
            run(guard, False, DRAFT="true")
            run(guard, True, DRAFT="true", UPSTREAMS="true")
            run(guard, False, EXPECTED="b"*40)
            run(guard, False, GITHUB_REF="refs/heads/other")
            run(draft, True)
            run(draft, True, REF="c"*40, PEELED=sha)
            run(draft, False, REF="c"*40)
            run(draft, False, TAG="0.1.1/../x")
            run(draft, False, TAG="v0.1.1")
            run(draft, False, DIGEST="0"*64)
            archive.write_bytes(b"changed")
            run(draft, False)


class CachedUpstreams(unittest.TestCase):
    def test_cached_official_package_members_without_execution(self):
        cache = ROOT / "target/verified-releases"
        pins = release.verify_cores.load()
        if not all((cache / name).exists() for key, item in pins.items()
                   for name, _ in release.verify_cores.inputs(key, item)):
            self.skipTest("optional offline amd64 release and source cache")
        with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
            binary = Path(tmp) / "fixture"
            binary.write_bytes(b"fixture CLI, never executed")
            dest = Path(tmp) / "package"
            sha = release.package(binary, dest, "0.0.0", "a"*40, "rustc fixture", cache)
            archive, = dest.glob("*.tar.gz")
            with patch.object(release, "output", return_value=HEADERS):
                release.verify(archive, sha, "0.0.0", "a"*40)
            with tarfile.open(archive) as t:
                executables = {m.name.split("/", 1)[1] for m in t if m.mode == 0o755}
                self.assertEqual(executables, {"kokorobox-dns", "cores/mosdns", "cores/AdGuardHome"})


if __name__ == "__main__":
    unittest.main()
