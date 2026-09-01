#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Export one E4 case per errata that cites a CVE.

On requests the host advisory NEVRAs. Off requests, for each package name,
the newest EVR in the eight updateinfo files with the host architecture
written on it. Success is the same presence test as e4_ablation_counts.py.
"""

from __future__ import annotations

import csv
import json
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import e4_ablation_counts as counts  # noqa: E402

OUT_DIR = HERE.parent / "data" / "e4"
JSON_PATH = OUT_DIR / "e4_cases.json"
CSV_PATH = OUT_DIR / "e4_cases.csv"


def nevra(name, epoch, version, release, arch) -> str:
    evr = f"{version}-{release}"
    if epoch and epoch != "0":
        evr = f"{epoch}:{evr}"
    return f"{name}-{evr}.{arch}"


def main() -> None:
    loaded = []
    pool = defaultdict(list)
    sources = []
    for product, arch, path in counts.PRODUCTS:
        updates, by_name = counts.load(path)
        loaded.append((product, arch, updates))
        sources.append({"product": product, "arch": arch, "file": path.name})
        for name, recs in by_name.items():
            for rec in recs:
                pool[name].append((product, rec))

    def newest(name):
        best = None
        best_key = None
        for product, rec in pool[name]:
            key = counts.evr_key(rec["epoch"], rec["version"], rec["release"])
            if best_key is None or key > best_key:
                best_key = key
                best = (product, rec)
        return best

    cases = []
    n = 0
    for product, host_arch, updates in loaded:
        present = set()
        for upd in updates:
            for pkg in upd["pkgs"]:
                present.add(
                    (pkg["name"], pkg["epoch"], pkg["version"], pkg["release"], pkg["arch"])
                )
        for upd in updates:
            if not upd["refs"] or not upd["pkgs"]:
                continue
            n += 1
            on_rpms = [
                nevra(p["name"], p["epoch"], p["version"], p["release"], p["arch"])
                for p in upd["pkgs"]
            ]
            on_ok = all(counts.installable(p["arch"], host_arch) for p in upd["pkgs"])
            off_rpms = []
            off_from = []
            fail = ""
            fail_pkg = ""
            fail_requested = ""
            fail_source = ""
            fail_source_arch = ""
            off_ok = True
            for pkg in upd["pkgs"]:
                src_product, src = newest(pkg["name"])
                req = (pkg["name"], src["epoch"], src["version"], src["release"], host_arch)
                requested = nevra(*req)
                off_rpms.append(requested)
                off_from.append(src_product)
                good = req in present and counts.installable(host_arch, host_arch)
                if good:
                    continue
                off_ok = False
                if fail:
                    continue
                if src["arch"] == "noarch":
                    fail = "noarch_stamped"
                elif src_product != product:
                    fail = "other_product"
                elif src["arch"] != host_arch:
                    fail = "other_arch"
                else:
                    fail = "evr_mismatch"
                fail_pkg = pkg["name"]
                fail_requested = requested
                fail_source = src_product
                fail_source_arch = src["arch"]
            cases.append(
                {
                    "id": f"E4-{n:05d}",
                    "product": product,
                    "host_arch": host_arch,
                    "errata": upd["id"],
                    "cves": upd["refs"],
                    "on_success": on_ok,
                    "off_success": off_ok,
                    "off_fail": fail,
                    "off_fail_package": fail_pkg,
                    "off_fail_requested": fail_requested,
                    "off_fail_source_product": fail_source,
                    "off_fail_source_arch": fail_source_arch,
                    "on_rpms": on_rpms,
                    "off_rpms": off_rpms,
                    "off_rpm_source_product": off_from,
                }
            )

    on_ok = sum(1 for c in cases if c["on_success"])
    off_ok = sum(1 for c in cases if c["off_success"])
    fail_counts = defaultdict(int)
    for c in cases:
        if c["off_fail"]:
            fail_counts[c["off_fail"]] += 1
    payload = {
        "provenance": (
            "E4 cases from the seven updateinfo files. One case is one errata "
            "that cites at least one CVE. on_rpms are the packages written in "
            "the host Product file. off_rpms replace each package name with the "
            "newest EVR of that name in any of the seven files and write the "
            "host architecture on it. A request succeeds when every NEVRA is "
            "present in the host Product file and the architecture is the host "
            "architecture, i686 on x86_64, or noarch. These rows are file facts, "
            "not a live package-manager log."
        ),
        "sources": sources,
        "count": len(cases),
        "on_success": on_ok,
        "off_success": off_ok,
        "off_fail": dict(fail_counts),
        "cases": cases,
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    JSON_PATH.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    with CSV_PATH.open("w", encoding="utf-8-sig", newline="") as handle:
        fields = [
            "id",
            "product",
            "host_arch",
            "errata",
            "cves",
            "on_success",
            "off_success",
            "off_fail",
            "off_fail_package",
            "off_fail_requested",
            "off_fail_source_product",
            "off_fail_source_arch",
            "on_rpms",
            "off_rpms",
        ]
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for case in cases:
            writer.writerow(
                {
                    "id": case["id"],
                    "product": case["product"],
                    "host_arch": case["host_arch"],
                    "errata": case["errata"],
                    "cves": "|".join(case["cves"]),
                    "on_success": case["on_success"],
                    "off_success": case["off_success"],
                    "off_fail": case["off_fail"],
                    "off_fail_package": case["off_fail_package"],
                    "off_fail_requested": case["off_fail_requested"],
                    "off_fail_source_product": case["off_fail_source_product"],
                    "off_fail_source_arch": case["off_fail_source_arch"],
                    "on_rpms": "|".join(case["on_rpms"]),
                    "off_rpms": "|".join(case["off_rpms"]),
                }
            )
    print(f"cases={len(cases)} on={on_ok} off={off_ok} fail={dict(fail_counts)}")
    print(JSON_PATH)
    print(CSV_PATH)


if __name__ == "__main__":
    main()
