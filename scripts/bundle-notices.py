#!/usr/bin/env python3
"""Write notices for the packages Cargo actually compiled, including native sources."""

import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SUPPLEMENTS = ROOT / "packaging/licenses"
LICENSE_NAME = re.compile(r"^(licen[cs]e|copying|copyright|notices?|unlicense)(?:$|[._-])", re.I)
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index#"
SHARED_LICENSE = {
    "mongodb-internal-macros": "mongodb",
    "openraft-macros": "openraft",
    "openraft-rt": "openraft",
    "openraft-rt-tokio": "openraft",
}


def main():
    packages = {}
    for line in sys.stdin:
        artifact = json.loads(line)
        if artifact["reason"] != "compiler-artifact":
            continue
        root = Path(artifact["manifest_path"]).parent
        if ROOT / "crates" in root.parents:
            continue
        package = artifact["package_id"]
        if not package.startswith(REGISTRY):
            sys.exit(f"Review notices and source location for {package}")
        name, version = package[len(REGISTRY):].split("@")
        packages[name, version] = root
    if not packages:
        sys.exit("No dependency artifacts in Cargo build output")

    print((ROOT / "THIRD-PARTY-NOTICES").read_text(), end="\n")
    if "musl" in sys.argv[1]:
        for library in ("musl", "libunwind"):
            print(library, (SUPPLEMENTS / f"{library}.txt").read_text(), sep="\n")

    # Group identical license texts without losing their copyright lines.
    texts = defaultdict(list)
    print("Cargo packages used during the build and their unmodified source archives:")
    for (name, version), root in sorted(packages.items()):
        package = f"{name}-{version}"
        print(f"{package}: https://static.crates.io/crates/{name}/{package}.crate")
        files = [p for p in sorted(root.rglob("*")) if LICENSE_NAME.match(p.name)
                 and p.suffix.lower() not in {".pm", ".rs"} and p.is_file()]
        if not files:
            # These crates omit a workspace-level license from their .crate archive.
            upstream = SHARED_LICENSE.get(name, name)
            supplement = SUPPLEMENTS / f"{upstream}-{version}.txt"
            if not supplement.is_file():
                sys.exit(f"Missing license text for {package}; review the upstream source")
            texts[supplement.read_text()].append(package)
        for path in files:
            texts[path.read_text()].append(f"{package}/{path.relative_to(root)}")
    for text, sources in texts.items():
        print("", *sources, "", text, sep="\n")


if __name__ == "__main__":
    main()
