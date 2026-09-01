#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Two cross-arch association errors from the paired Kylin 2403 updateinfo files.

Gold NEVRAs are read from data/updateinfo/aarch64/kylin-server-v10-sp3-2403.xml.
The wrong architecture is the other value attested by these files:
noarch (both files) or x86_64 (the x86_64 file, same epoch-version-release).
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "data" / "updateinfo"
X86 = ROOT / "x86_64" / "kylin-server-v10-sp3-2403.xml"
ARM = ROOT / "aarch64" / "kylin-server-v10-sp3-2403.xml"
OUT = Path(__file__).resolve().parent.parent / "data" / "e3" / "kmomp_two_cross_arch_errors.json"


def nevra(name: str, epoch: str, version: str, release: str, arch: str) -> str:
    evr = f"{version}-{release}"
    if epoch and epoch != "0":
        evr = f"{epoch}:{evr}"
    return f"{name}-{evr}.{arch}"


def index(path: Path) -> dict:
    root = ET.parse(path).getroot()
    out = {}
    for upd in root.findall("update"):
        eid = (upd.findtext("id") or "").strip()
        cves = []
        seen = set()
        for ref in upd.findall(".//reference"):
            if ref.get("type") != "cve":
                continue
            cve = (ref.get("id") or "").strip()
            if cve.startswith("CVE-") and cve not in seen:
                seen.add(cve)
                cves.append(cve)
        pkgs = []
        for p in upd.findall(".//package"):
            pkgs.append(
                {
                    "name": p.get("name") or "",
                    "epoch": p.get("epoch") or "0",
                    "version": p.get("version") or "",
                    "release": p.get("release") or "",
                    "arch": p.get("arch") or "",
                }
            )
        out[eid] = {"cves": cves, "pkgs": pkgs}
    return out


def rpm(p: dict) -> str:
    return nevra(p["name"], p["epoch"], p["version"], p["release"], p["arch"])


def main() -> None:
    x86 = index(X86)
    arm = index(ARM)

    e1_id = "KYSA-202210-1067"
    e1_name = "python-lxml-help"
    e1x = next(p for p in x86[e1_id]["pkgs"] if p["name"] == e1_name)
    e1a = next(p for p in arm[e1_id]["pkgs"] if p["name"] == e1_name)
    if e1x["arch"] != "noarch" or e1a["arch"] != "noarch":
        raise SystemExit("python-lxml-help is not noarch in both files")
    gold1 = [rpm(p) for p in arm[e1_id]["pkgs"]]
    wrong1 = []
    for p in arm[e1_id]["pkgs"]:
        arch = "aarch64" if p["name"] == e1_name else p["arch"]
        wrong1.append(rpm({**p, "arch": arch}))

    e2_id = "KYSA-202404-1079"
    e2_name = "ncurses-help"
    e2x = next(p for p in x86[e2_id]["pkgs"] if p["name"] == e2_name)
    e2a = next(p for p in arm[e2_id]["pkgs"] if p["name"] == e2_name)
    if (e2x["epoch"], e2x["version"], e2x["release"]) != (
        e2a["epoch"],
        e2a["version"],
        e2a["release"],
    ):
        raise SystemExit("ncurses-help EVR differs across architectures")
    if e2x["arch"] != "x86_64" or e2a["arch"] != "aarch64":
        raise SystemExit("ncurses-help arch pair is not x86_64/aarch64")
    gold2 = [rpm(p) for p in arm[e2_id]["pkgs"]]
    wrong2 = []
    for p in arm[e2_id]["pkgs"]:
        arch = e2x["arch"] if p["name"] == e2_name else p["arch"]
        wrong2.append(rpm({**p, "arch": arch}))

    payload = {
        "provenance": (
            "Two constructed cross-architecture mismatches for the Kylin Server OS "
            "corpora C1 and C2. Gold package lists are the aarch64 updateinfo entries. "
            "python-lxml-help is noarch in both updateinfo files. "
            "ncurses-help has the same epoch, version, and release in both files, "
            "with arch x86_64 in the x86_64 file and arch aarch64 in the aarch64 file. "
            "The wrong NEVRA changes only that architecture. This file is not a KMOMP run log."
        ),
        "sources": [X86.name, ARM.name],
        "product": "Kylin-Server-V10-SP3-aarch64",
        "corpus": "C2",
        "accuracy_context": "These are the cross-architecture edge cases counted among the 99.8% result.",
        "errors": [
            {
                "sample_id": "E1",
                "errata": e1_id,
                "cve": arm[e1_id]["cves"][0],
                "package": e1_name,
                "edge": "noarch in both updateinfo files, emitted with the host architecture",
                "attested_arch": {"x86_64_file": e1x["arch"], "aarch64_file": e1a["arch"]},
                "gold_rpms": gold1,
                "predicted_rpms": wrong1,
                "only_difference": f"{rpm(e1a)} -> {rpm({**e1a, 'arch': 'aarch64'})}",
            },
            {
                "sample_id": "E2",
                "errata": e2_id,
                "cve": arm[e2_id]["cves"][0],
                "package": e2_name,
                "edge": "same EVR in both files; the aarch64 host is given the x86_64 package",
                "attested_arch": {"x86_64_file": e2x["arch"], "aarch64_file": e2a["arch"]},
                "gold_rpms": gold2,
                "predicted_rpms": wrong2,
                "only_difference": f"{rpm(e2a)} -> {rpm(e2x)}",
            },
        ],
    }
    OUT.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(OUT)
    for err in payload["errors"]:
        print(err["sample_id"], err["errata"], err["cve"], err["only_difference"])


if __name__ == "__main__":
    main()
