#!/usr/bin/env python3
"""Generate a deterministic SPDX 2.3 JSON SBOM from `cargo metadata --locked`."""

import argparse
import datetime
import json
import re
import subprocess
import sys


def spdx_id(name: str, version: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9.-]", "-", f"{name}-{version}")
    return f"SPDXRef-Package-{safe}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate SPDX 2.3 JSON SBOM from Cargo.lock")
    parser.add_argument("--version", required=True, help="Release tag or version (e.g. v0.1.0)")
    parser.add_argument("--out", required=True, help="Output SPDX JSON file path")
    parser.add_argument("--namespace", default="https://github.com/echaouchna/keyveil/spdx")
    args = parser.parse_args()

    meta_raw = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--all-features"],
        text=True,
    )
    meta = json.loads(meta_raw)

    packages = []
    relationships = []
    root_id = None

    for pkg in sorted(meta.get("packages", []), key=lambda p: (p["name"], p["version"])):
        name = pkg["name"]
        ver = pkg["version"]
        pid = spdx_id(name, ver)
        source = pkg.get("source") or ""
        is_root = name == "keyveil" and not source
        if is_root:
            root_id = pid

        license_expr = pkg.get("license") or "NOASSERTION"
        download = (
            f"https://crates.io/api/v1/crates/{name}/{ver}/download"
            if source.startswith("registry+")
            else (pkg.get("repository") or "NOASSERTION")
        )
        entry = {
            "SPDXID": pid,
            "name": name,
            "versionInfo": ver,
            "downloadLocation": download,
            "filesAnalyzed": False,
            "licenseConcluded": license_expr,
            "licenseDeclared": license_expr,
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": f"pkg:cargo/{name}@{ver}",
                }
            ],
        }
        packages.append(entry)

    if root_id:
        relationships.append(
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": root_id,
            }
        )
        for pkg in packages:
            if pkg["SPDXID"] != root_id:
                relationships.append(
                    {
                        "spdxElementId": root_id,
                        "relationshipType": "DEPENDS_ON",
                        "relatedSpdxElement": pkg["SPDXID"],
                    }
                )

    created = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sbom = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"keyveil-{args.version}",
        "documentNamespace": f"{args.namespace}/keyveil-{args.version}",
        "creationInfo": {
            "created": created,
            "creators": ["Tool: keyveil-spdx-generator"],
        },
        "packages": packages,
        "relationships": relationships,
    }

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(sbom, fh, indent=2)
        fh.write("\n")

    print(f"Wrote SPDX 2.3 SBOM ({len(packages)} packages) to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
