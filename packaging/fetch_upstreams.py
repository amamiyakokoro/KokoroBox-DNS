"""Explicitly authorized release runner only. No execution of any upstream files."""
import os
from pathlib import Path
import subprocess
import verify_cores


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("TEST_UPSTREAMS") != "true":
        raise SystemExit("verified upstream downloads must be explicitly enabled")
    cache = Path(os.environ["RUNNER_TEMP"]) / "verified-releases"
    cache.mkdir(mode=0o700)
    for key, item in verify_cores.load().items():
        for name, pin in verify_cores.inputs(key, item):
            subprocess.run(["curl", "--disable", "--fail", "--silent", "--show-error", "--location",
                            "--proto", "=https", "--proto-redir", "=https", "--max-time", "180",
                            "--max-filesize", str(pin["size"]), "--output", cache / name, pin["url"]],
                           check=True)
    # Packaging reads and checks each file before using any of its contents.


if __name__ == "__main__":
    main()
