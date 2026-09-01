#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build 1,000 E3 samples from a Kylin updateinfo document.

A sample is one (errata, CVE) pair. gold_rpms is that advisory's package
list, written as NEVRA. Epoch is omitted when it is 0.

The 1,000 rows are a round-robin over advisories that cite at least one
CVE, so one advisory cannot fill the set. This file records the vendor
mapping. It does not mark any platform correct or incorrect.
"""

from __future__ import annotations

import csv
import hashlib
import json
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "data" / "updateinfo" / "x86_64" / "kylin-server-v10-sp3-2403.xml"
OUT_DIR = Path(__file__).resolve().parent / "e3"
N = 1000
PRODUCT = "Kylin-Server-V10-SP3-2403-aarch64"


def nevra(name: str, epoch: str, version: str, release: str, arch: str) -> str:
    evr = f"{version}-{release}"
    if epoch and epoch != "0":
        evr = f"{epoch}:{evr}"
    return f"{name}-{evr}.{arch}"


def repo_of(url: str) -> str:
    if "/updates/" in url:
        return "update"
    if "/base/" in url:
        return "base"
    return "custom"


def arch_mix(arches: set[str]) -> str:
    kinds = {a for a in arches if a}
    if kinds == {"aarch64"}:
        return "aarch64"
    if kinds == {"noarch"}:
        return "noarch"
    if kinds <= {"aarch64", "noarch"}:
        return "aarch64+noarch"
    return "+".join(sorted(kinds))


def case_class(mix: str) -> str:
    if mix == "aarch64":
        return "direct"
    if mix == "noarch":
        return "noarch"
    if mix == "aarch64+noarch":
        return "mixed_noarch"
    return "other_arch"


def parse_and_count(path: Path) -> tuple[list[dict], dict]:
    """Same as parse, but the pair count is taken before round-robin removal."""
    root = ET.parse(path).getroot()
    by_errata: dict[str, list[dict]] = defaultdict(list)
    updates = 0
    skipped_no_cve = 0
    for upd in root.findall("update"):
        updates += 1
        errata = (upd.findtext("id") or "").strip()
        release = (upd.findtext("release") or "").strip()
        issued = ""
        issued_el = upd.find("issued")
        if issued_el is not None:
            issued = issued_el.get("date") or ""
        advisory_severity = (upd.findtext("severity") or "").strip()
        seen = set()
        refs = []
        for ref in upd.findall(".//reference"):
            if ref.get("type") != "cve":
                continue
            cve = (ref.get("id") or "").strip()
            if not cve.startswith("CVE-") or cve in seen:
                continue
            seen.add(cve)
            refs.append((cve, (ref.get("severity") or "").strip()))
        if not refs:
            skipped_no_cve += 1
            continue
        pkgs = []
        repos = set()
        arches = set()
        for pkg in upd.findall(".//package"):
            name = pkg.get("name") or ""
            version = pkg.get("version") or ""
            release_s = pkg.get("release") or ""
            arch = pkg.get("arch") or ""
            if not name or not version or not arch:
                continue
            pkgs.append(nevra(name, pkg.get("epoch") or "0", version, release_s, arch))
            arches.add(arch)
            repos.add(repo_of(pkg.get("src") or ""))
        if not pkgs:
            continue
        if repos == {"update"}:
            repository = "update"
        elif repos == {"base"}:
            repository = "base"
        elif len(repos) > 1:
            repository = "mixed"
        else:
            repository = next(iter(repos))
        mix = arch_mix(arches)
        for cve, cve_severity in refs:
            by_errata[errata].append(
                {
                    "product": PRODUCT,
                    "release": release,
                    "arch": "aarch64",
                    "repository": repository,
                    "errata": errata,
                    "cve": cve,
                    "cve_severity": cve_severity,
                    "advisory_severity": advisory_severity,
                    "issued": issued,
                    "gold_rpms": list(pkgs),
                    "arch_mix": mix,
                    "case_class": case_class(mix),
                }
            )
    pair_count = sum(len(v) for v in by_errata.values())
    keys = sorted(by_errata)
    queues = {k: list(by_errata[k]) for k in keys}
    selected: list[dict] = []
    while len(selected) < N:
        progressed = False
        for key in keys:
            if queues[key]:
                selected.append(queues[key].pop(0))
                progressed = True
                if len(selected) == N:
                    break
        if not progressed:
            break
    for i, row in enumerate(selected, start=1):
        row["sample_id"] = f"S{i:04d}"
        row["n_gold_rpms"] = len(row["gold_rpms"])
    meta = {
        "updates": updates,
        "updates_without_cve": skipped_no_cve,
        "advisories_with_cve": len(keys),
        "errata_cve_pairs_available": pair_count,
        "selected": len(selected),
    }
    return selected, meta


def composition(rows: list[dict]) -> dict:
    by_class: dict[str, int] = {}
    by_repo: dict[str, int] = {}
    errata = set()
    cves = set()
    for row in rows:
        by_class[row["case_class"]] = by_class.get(row["case_class"], 0) + 1
        by_repo[row["repository"]] = by_repo.get(row["repository"], 0) + 1
        errata.add(row["errata"])
        cves.add(row["cve"])
    return {
        "by_case_class": by_class,
        "by_repository": by_repo,
        "distinct_errata": len(errata),
        "distinct_cves": len(cves),
    }


def main() -> None:
    digest = hashlib.sha256(SRC.read_bytes()).hexdigest()
    rows, meta = parse_and_count(SRC)
    if len(rows) != N:
        raise SystemExit(f"expected {N} samples, got {len(rows)}")
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        "provenance": (
            "E3 fixture drawn from the Kylin updateinfo document "
            f"{SRC.name}. Each row is one (errata, CVE) pair. "
            "gold_rpms is the advisory package list for Product "
            f"{PRODUCT}. Rows were taken round-robin across advisories. "
            "The source document contains aarch64 and noarch packages only. "
            "This file does not label KMOMP, Satellite, Ansible AWX, or SUSE Manager."
        ),
        "source": {
            "path": str(SRC),
            "sha256": digest,
            "release": "Kylin_Server_V10_SP3_2403",
        },
        "selection": meta,
        "count": len(rows),
        "composition": composition(rows),
        "samples": rows,
    }
    json_path = OUT_DIR / "cve_patch_samples_1000.json"
    csv_path = OUT_DIR / "cve_patch_samples_1000.csv"
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    try:
        json_path.write_text(text, encoding="utf-8")
    except PermissionError:
        json_path = json_path.with_name(json_path.stem + "_new" + json_path.suffix)
        json_path.write_text(text, encoding="utf-8")
        print("LOCKED", OUT_DIR / "cve_patch_samples_1000.json")
    fields = [
        "sample_id",
        "case_class",
        "product",
        "release",
        "arch",
        "repository",
        "errata",
        "cve",
        "cve_severity",
        "advisory_severity",
        "issued",
        "arch_mix",
        "n_gold_rpms",
        "gold_rpms",
    ]
    try:
        fh = csv_path.open("w", encoding="utf-8", newline="")
    except PermissionError:
        print("LOCKED", csv_path)
        csv_path = csv_path.with_name(csv_path.stem + "_new" + csv_path.suffix)
        fh = csv_path.open("w", encoding="utf-8", newline="")
    with fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            flat = {k: row[k] for k in fields if k != "gold_rpms"}
            flat["gold_rpms"] = ";".join(row["gold_rpms"])
            writer.writerow(flat)
    print(json_path)
    print(csv_path)
    print(json.dumps({"source_sha256": digest, **meta, **payload["composition"]}, ensure_ascii=False))


if __name__ == "__main__":
    main()
