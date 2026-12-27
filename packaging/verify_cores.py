"""Offline verification only. Do not fetch, install or run upstream executables."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import zipfile

LOCK = Path(__file__).with_name("cores.lock.json")
PROJECTS = {"mosdns": ("IrineSistiana/mosdns", "dns-engine", "LICENSE"),
            "adguardhome": ("AdguardTeam/AdGuardHome", "optional-frontend", "LICENSE.txt")}
MACHINES = {"linux-amd64": 62, "linux-arm64": 183}
LIMIT = 64 * 1024 * 1024


def require(ok, message="invalid core lock"):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def load(path=LOCK):
    pins = json.loads(path.read_bytes(), object_pairs_hook=unique)
    require(pins.keys() == PROJECTS.keys())
    for key, (repo, role, license_file) in PROJECTS.items():
        item = pins[key]
        require((item["repository"], item["role"], item["license_file"]) == (repo, role, license_file))
        require(item["license"] == "GPL-3.0")
        require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", item["version"]))
        for field in ("commit", "license_blob"):
            require(re.fullmatch("[a-f0-9]{40}", item[field]))
        base = "https://github.com/" + repo
        require(item["source"] == base + "/tree/" + item["commit"])
        snapshot = item["source_archive"]
        require(snapshot["url"] == f"https://codeload.github.com/{repo}/tar.gz/{item['commit']}")
        require(type(snapshot["size"]) is int and 0 < snapshot["size"] <= LIMIT)
        require(re.fullmatch("[a-f0-9]{64}", snapshot["sha256"]))
        require(item["assets"].keys() == MACHINES.keys())
        for target, asset in item["assets"].items():
            filename = (f"mosdns-{target}.zip" if key == "mosdns"
                        else "AdGuardHome_" + target.replace("-", "_") + ".tar.gz")
            require(asset["url"] == base + "/releases/download/" + item["version"] + "/" + filename)
            require(type(asset["size"]) is int and 0 < asset["size"] <= LIMIT)
            require(re.fullmatch("[a-f0-9]{64}", asset["sha256"]))
            require(re.fullmatch("[a-f0-9]{64}", asset["binary_sha256"]))
    return pins


def read_regular(path, size, error):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_size == size, error)
        data = stream.read(size + 1)
    require(len(data) == size, error)
    return data


def verify(key, target, path, asset):
    label = "MosDNS" if key == "mosdns" else "AdGuard Home"
    error = f"Expected the official {label} {target} archive"
    raw = read_regular(path, asset["size"], error)
    require(hashlib.sha256(raw).hexdigest() == asset["sha256"], error)
    # Read one regular entry in memory. No archive pathname is written to disk.
    if key == "mosdns":
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            member, = [m for m in archive.infolist() if m.filename == "mosdns"]
            require(stat.S_ISREG(member.external_attr >> 16) and 20 <= member.file_size <= LIMIT, error)
            binary = archive.read(member)
    else:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            member, = [m for m in archive if m.name == "./AdGuardHome/AdGuardHome"]
            require(member.isfile() and 20 <= member.size <= LIMIT, error)
            binary = archive.extractfile(member).read()
    require(binary[:6] == b"\x7fELF\x02\x01" and
            int.from_bytes(binary[18:20], "little") == MACHINES[target], "wrong ELF architecture")
    require(hashlib.sha256(binary).hexdigest() == asset["binary_sha256"], "binary digest mismatch")
    return binary


def inputs(key, item):
    """The exact input pair used by both the offline packager and opt-in CI."""
    asset = item["assets"]["linux-amd64"]
    return ((item["version"] + "-" + asset["url"].split("/")[-1], asset),
            (key + "-" + item["commit"] + ".tar.gz", item["source_archive"]))


def source_license(item, data):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as source:
        require(source.pax_headers.get("comment") == item["commit"], "source revision mismatch")
        root = item["repository"].split("/")[1] + "-" + item["commit"]
        member = source.getmember(root + "/" + item["license_file"])
        require(member.isfile() and 0 < member.size <= 1024 * 1024, "missing upstream license")
        raw = source.extractfile(member).read()
        blob = hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest()
        require(blob == item["license_blob"], "upstream license mismatch")
        return raw


BINARIES = {"mosdns": "cores/mosdns", "adguardhome": "cores/AdGuardHome"}


def members(key):
    return BINARIES[key], "sources/" + key + ".tar.gz", "licenses/" + key + ".txt"


def payload(cache):
    pins = load()
    files = {}
    for key, item in pins.items():
        binary, source, license_name = members(key)
        (archive, asset), (name, snapshot) = inputs(key, item)
        files[binary] = verify(key, "linux-amd64", cache / archive, asset)
        data = read_regular(cache / name, snapshot["size"], "source size mismatch")
        require(hashlib.sha256(data).hexdigest() == snapshot["sha256"], "source digest mismatch")
        files[source] = data
        files[license_name] = source_license(item, data)
    return files


def check_payload(files):
    """Check extracted members against the reviewed checkout, independent of internal sums."""
    for key, item in load().items():
        binary, source, license_name = members(key)
        expected = item["assets"]["linux-amd64"]["binary_sha256"]
        require(hashlib.sha256(files[binary]).hexdigest() == expected, "bundled binary mismatch")
        archive = item["source_archive"]
        data = files[source]
        require(len(data) == archive["size"] and hashlib.sha256(data).hexdigest() == archive["sha256"],
                "bundled source mismatch")
        require(files[license_name] == source_license(item, data), "bundled license mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", choices=PROJECTS)
    parser.add_argument("target", choices=MACHINES)
    parser.add_argument("archive", type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--compare", type=Path, help="compare an existing regular executable without running it")
    group.add_argument("--stage", type=Path, help="write a new non-executable test copy in a private directory")
    args = parser.parse_args()
    item = load()[args.project]
    binary = verify(args.project, args.target, args.archive, item["assets"][args.target])
    if args.compare:
        error = "existing binary differs from the verified archive"
        require(read_regular(args.compare, len(binary), error) == binary, error)
    if args.stage:
        with args.stage.open("xb") as out:
            out.write(binary)
    print(args.project, item["version"], args.target, "binary SHA-256", hashlib.sha256(binary).hexdigest())


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, zipfile.BadZipFile) as exc:
        raise SystemExit(str(exc)) from None
