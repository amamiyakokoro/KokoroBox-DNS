"""Build the release archive from the already compiled musl executable (CI only)."""
import argparse
import gzip
import io
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

import verify_cores

ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-unknown-linux-musl"
NAME = "kokorobox-dns"
ASSET = NAME + "-{tag}-linux-x86_64-musl"


CORES = [name for key in verify_cores.PROJECTS for name in verify_cores.members(key)]
EXECUTABLES = {NAME, *verify_cores.BINARIES.values()}


def output(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True, env={**os.environ, "LC_ALL": "C"}).strip()


def check_elf(headers):
    # Static PIE can have a dynamic section. Reject an interpreter or shared libraries.
    if not (re.search(r"Class:\s+ELF64\b", headers)
            and re.search(r"Machine:\s+Advanced Micro Devices X86-64\b", headers)
            and re.search(r"^\s*LOAD\s", headers, re.M)
            and not re.search(r"\bINTERP\b|\(NEEDED\)|GLIBC_", headers)):
        raise ValueError("expected static x86-64 Linux executable")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_info(tag, commit, compiler):
    pins = verify_cores.load()
    return (f"tag={tag}\ncommit={commit}\ntarget={TARGET}\ncompiler={compiler}\n"
            f"cargo_lock_sha256={digest(ROOT / 'Cargo.lock')}\n"
            f"cores_lock_sha256={digest(verify_cores.LOCK)}\n"
            f"mosdns=bundled-{pins['mosdns']['version']}\n"
            f"adguardhome=optional-bundled-{pins['adguardhome']['version']}\n"
            "console=embedded\n")


def resources():
    return {"LICENSE": ROOT / "LICENSE",
            "cores.lock.json": verify_cores.LOCK,
            "verify_cores.py": ROOT / "packaging/verify_cores.py",
            "rocky-smoke.json": ROOT / "packaging/rocky-smoke.json",
            "kokorobox-dns@.service": ROOT / "packaging/systemd/kokorobox-dns@.service",
            "ROCKY.md": ROOT / "docs/ROCKY.md"}


def package(binary, directory, version, commit, compiler, cache):
    tag = version
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", tag) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("invalid version or commit")
    name = ASSET.format(tag=tag)
    payload = verify_cores.payload(cache)
    directory.mkdir()
    archive = directory / (name + ".tar.gz")
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        info = Path(tmp) / "BUILDINFO"
        info.write_text(build_info(tag, commit, compiler))
        files = {NAME: binary, "BUILDINFO": info, **resources()}
        for key in CORES:
            path = Path(tmp) / key
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(payload[key])
            files[key] = path
        checks = Path(tmp) / "SHA256SUMS"
        checks.write_text("".join(f"{digest(path)}  {key}\n" for key, path in files.items()))
        # Do not include the wall clock, original ownership or runner paths.
        with (archive.open("xb") as raw,
              gzip.GzipFile(filename="", mode="wb", mtime=0, fileobj=raw) as compressed,
              tarfile.open(mode="w", fileobj=compressed) as tar):
            for key, path in {**files, "SHA256SUMS": checks}.items():
                meta = tar.gettarinfo(str(path), f"{name}/{key}")
                if not meta.isfile():
                    raise ValueError("package members must be regular files")
                meta.uid = meta.gid = meta.mtime = 0
                meta.uname = meta.gname = ""
                meta.mode = 0o755 if key in EXECUTABLES else 0o644
                with path.open("rb") as stream:
                    tar.addfile(meta, stream)
    checksum = digest(archive)
    (directory / "SHA256SUMS").write_text(f"{checksum}  {archive.name}\n")
    return checksum


def verify(archive, expected, version, commit):
    """Inspect a local candidate against reviewed sources without running the payload."""
    if not (re.fullmatch(r"[0-9a-f]{64}", expected) and re.fullmatch(r"[0-9a-f]{40}", commit)
            and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)):
        raise ValueError("invalid expectations")
    limit = 128 * 1024 * 1024
    with archive.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("archive digest or size mismatch")
    prefix = ASSET.format(tag=version) + "/"
    paths = resources()
    keys = [NAME, "BUILDINFO", *paths, *CORES]
    contents = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        for key in [*keys, "SHA256SUMS"]:
            item = tar.next()
            if (item is None or item.name != prefix + key or item.type != tarfile.REGTYPE
                    or item.mode != (0o755 if key in EXECUTABLES else 0o644)
                    or not 0 < item.size <= limit):
                raise ValueError("unexpected archive member")
            limit -= item.size
            contents[key] = tar.extractfile(item).read()
        if tar.next() is not None:
            raise ValueError("extra archive member")
    sums = "".join(f"{hashlib.sha256(contents[k]).hexdigest()}  {k}\n" for k in keys)
    if sums.encode() != contents["SHA256SUMS"]:
        raise ValueError("internal hash mismatch")
    if any(contents[k] != p.read_bytes() for k, p in paths.items()):
        raise ValueError("reviewed resource mismatch")
    verify_cores.check_payload(contents)
    info = contents["BUILDINFO"].decode()
    compiler = re.search(r"^compiler=(rustc [^\r\n]+)$", info, re.M)
    if not compiler or info != build_info(version, commit, compiler[1]):
        raise ValueError("build metadata mismatch")
    with tempfile.TemporaryDirectory() as folder:
        binary = Path(folder) / NAME
        binary.write_bytes(contents[NAME])
        check_elf(output("readelf", "-WhldV", binary))


def main():
    commit = output("git", "rev-parse", "HEAD")
    if commit != os.environ["GITHUB_SHA"]:
        raise ValueError("unexpected checkout")
    metadata = json.loads(output("cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version=1"))
    project, = metadata["packages"]
    version = project["version"]
    binary = Path(metadata["target_directory"]) / TARGET / "release" / NAME
    check_elf(output("readelf", "-WhldV", binary))
    if project["name"] != NAME or output(binary, "--version") != f"{NAME} {version}":
        raise ValueError("version mismatch")
    checksum = package(binary, ROOT / "dist", version, commit, output("rustc", "--version"),
                       Path(os.environ["RUNNER_TEMP"]) / "verified-releases")
    with open(os.environ["GITHUB_OUTPUT"], "a") as result:
        result.write(f"tag={version}\nsha256={checksum}\n")


if __name__ == "__main__":
    import sys
    if len(sys.argv) == 1:
        main()
    else:
        parser = argparse.ArgumentParser(description="Offline candidate check in a reviewed checkout")
        parser.add_argument("--verify", type=Path, required=True)
        parser.add_argument("--sha256", required=True)
        parser.add_argument("--version", required=True)
        parser.add_argument("--commit", required=True)
        args = parser.parse_args()
        verify(args.verify, args.sha256, args.version, args.commit)
        print("PASS candidate digest, package contents, build metadata and static x86-64 ELF")
