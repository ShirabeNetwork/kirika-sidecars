# Copyright (c) 2026 ShirabeNetwork. All rights reserved. See LICENSE.
"""Collect the licence texts of every Go module linked into a binary.

Usage: python3 collect_licenses.py BINARY OUT_FILE

Reads the build info embedded by the Go toolchain (`go version -m`), finds
each module (after `=>` replacements) in the local module cache and
concatenates its LICENSE / COPYING / NOTICE files, plus the Go toolchain's
own LICENSE. Fails if a module has no licence file, so a release never ships
without the texts its dependencies require.
"""

import os
import subprocess
import sys

NAMES = ("LICENSE", "LICENCE", "COPYING", "NOTICE")


def escape(path: str) -> str:
    # Module cache case-encoding: an upper-case letter becomes "!" + lower.
    return "".join("!" + c.lower() if c.isupper() else c for c in path)


def go_env(key: str) -> str:
    return subprocess.run(["go", "env", key], check=True, capture_output=True,
                          text=True).stdout.strip()


def modules(binary: str) -> list[tuple[str, str]]:
    out = subprocess.run(["go", "version", "-m", binary], check=True,
                         capture_output=True, text=True).stdout
    mods: list[tuple[str, str]] = []
    for line in out.splitlines():
        f = line.split()
        if len(f) >= 3 and f[0] == "dep":
            mods.append((f[1], f[2]))
        elif len(f) >= 3 and f[0] == "=>" and mods:
            mods[-1] = (f[1], f[2])  # replacement of the dep just listed
    return sorted(set(mods))


def licence_files(directory: str) -> list[str]:
    try:
        entries = sorted(os.listdir(directory))
    except FileNotFoundError:
        return []
    return [os.path.join(directory, e) for e in entries
            if os.path.isfile(os.path.join(directory, e))
            and e.upper().startswith(NAMES)]


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    binary, out_path = sys.argv[1], sys.argv[2]
    cache = go_env("GOMODCACHE")
    sections: list[str] = []
    missing: list[str] = []

    goroot_files = licence_files(go_env("GOROOT"))
    if not goroot_files:
        missing.append("Go toolchain (GOROOT)")
    for p in goroot_files:
        with open(p, encoding="utf-8", errors="replace") as fh:
            sections.append(f"==== Go toolchain and standard library: {os.path.basename(p)} ====\n{fh.read()}")

    for path, version in modules(binary):
        files = licence_files(os.path.join(cache, f"{escape(path)}@{version}"))
        if not files:
            missing.append(f"{path} {version}")
            continue
        for p in files:
            with open(p, encoding="utf-8", errors="replace") as fh:
                sections.append(f"==== {path} {version}: {os.path.basename(p)} ====\n{fh.read()}")

    if missing:
        print("no licence file found for:\n  " + "\n  ".join(missing), file=sys.stderr)
        return 1
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("Third-party licences of the Go modules linked into the Naive Caddy binaries.\n\n")
        fh.write("\n\n".join(sections))
    print(f"wrote {len(sections)} licence texts to {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
