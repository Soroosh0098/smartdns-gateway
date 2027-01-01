#!/usr/bin/env python3
"""Generate or verify a bounded manifest for all externally built archives."""
import argparse
import hashlib
import json
import pathlib
import re
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
REL = pathlib.Path("bin/releases")
CLIENT = pathlib.Path("bin/client-releases")
EXPECTED = sorted(
    [str(REL / f"smartdns-gateway-dev-linux-{arch}.tar.gz") for arch in ("amd64", "arm64")]
    + [str(CLIENT / f"smartdns-check-dev-{os}-{arch}.tar.gz")
       for os in ("linux", "darwin", "windows") for arch in ("amd64", "arm64")]
)
MANIFEST = ROOT / "bin/release-manifest.json"


def digest(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 32 * 1024 * 1024:
        raise ValueError(f"invalid bounded release file: {path.name}")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def command(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()


def inventory():
    entries = []
    for name in EXPECTED:
        path = ROOT / name
        sha = digest(path)
        # Match the checksum and exact expected basename, never trust an
        # arbitrary path embedded in a downloaded checksum file.
        sidecar = pathlib.Path(str(path) + ".sha256")
        if sidecar.is_symlink() or not sidecar.is_file() or sidecar.stat().st_size > 256:
            raise ValueError(f"invalid checksum sidecar: {name}")
        fields = sidecar.read_text().strip().split()
        if fields != [sha, name]:
            raise ValueError(f"checksum or path mismatch: {name}")
        entries.append({"path": name, "bytes": path.stat().st_size, "sha256": sha})
    return entries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--commit", help="trusted exact expected Git commit (required for verification)")
    args = parser.parse_args()
    if args.verify:
        if not args.commit or not re.fullmatch(r"[a-f0-9]{40}", args.commit):
            parser.error("--verify requires trusted full --commit")
        if MANIFEST.is_symlink() or not MANIFEST.is_file() or MANIFEST.stat().st_size > 16_384:
            raise ValueError("invalid bounded release manifest")
        data = json.loads(MANIFEST.read_text())
        if data.get("schema") != 1 or data.get("commit") != args.commit or data.get("archives") != inventory():
            raise ValueError("release manifest verification failed")
        for path, key in [("go.sum", "goSumSHA256"), ("ui/package-lock.json", "uiLockSHA256")]:
            if data.get(key) != digest(ROOT / path):
                raise ValueError(f"lockfile identity mismatch: {path}")
        print(f"Verified eight checksummed archives for {args.commit}; authenticate source independently.")
    else:
        commit = command("git", "rev-parse", "HEAD")
        if command("git", "status", "--porcelain"):
            raise ValueError("release manifest requires clean source")
        data = {
            "schema": 1, "commit": commit, "go": command("go", "version"), "node": command("node", "--version"),
            "goSumSHA256": digest(ROOT / "go.sum"), "uiLockSHA256": digest(ROOT / "ui/package-lock.json"),
            "archives": inventory(),
        }
        with MANIFEST.open("x", encoding="utf-8") as stream:
            json.dump(data, stream, indent=2)
            stream.write("\n")
        print(f"Release manifest created for {commit}")


if __name__ == "__main__":
    main()
