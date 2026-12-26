"""Build the release archive from the already compiled musl executable (CI only)."""
import gzip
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


def package(binary, directory, version, commit, compiler):
    tag = "v" + version
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("invalid version or commit")
    pins = verify_cores.load()
    name = ASSET.format(tag=tag)
    directory.mkdir()
    archive = directory / (name + ".tar.gz")
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        info = Path(tmp) / "BUILDINFO"
        info.write_text(f"tag={tag}\ncommit={commit}\ntarget={TARGET}\ncompiler={compiler}\n"
                        f"cargo_lock_sha256={digest(ROOT / 'Cargo.lock')}\n"
                        f"cores_lock_sha256={digest(verify_cores.LOCK)}\n"
                        f"mosdns=external-{pins['mosdns']['version']}\n"
                        f"adguardhome=optional-external-{pins['adguardhome']['version']}\n"
                        "console=embedded\n")
        files = {NAME: binary, "BUILDINFO": info, "LICENSE": ROOT / "LICENSE",
                 "cores.lock.json": verify_cores.LOCK,
                 "verify_cores.py": ROOT / "packaging/verify_cores.py",
                 "rocky-smoke.json": ROOT / "packaging/rocky-smoke.json",
                 "ROCKY.md": ROOT / "docs/ROCKY.md"}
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
                meta.mode = 0o755 if key == NAME else 0o644
                with path.open("rb") as stream:
                    tar.addfile(meta, stream)
    checksum = digest(archive)
    (directory / "SHA256SUMS").write_text(f"{checksum}  {archive.name}\n")
    return checksum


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
    checksum = package(binary, ROOT / "dist", version, commit, output("rustc", "--version"))
    with open(os.environ["GITHUB_OUTPUT"], "a") as result:
        result.write(f"tag=v{version}\nsha256={checksum}\n")


if __name__ == "__main__":
    main()
