#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Count install outcomes from updateinfo, association on vs off.

A case is one errata on one host Product. The On arm requests the packages
as written in that Product's updateinfo. The Off arm, for each package name
in the host errata, takes the newest EVR of that name in any loaded file
and writes the host architecture on it.

Install succeeds only when every requested (name, epoch, version, release, arch)
is present in the host Product file and the arch is the host arch or noarch.
No rate is invented; this script only counts those file facts.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "data" / "updateinfo"

PRODUCTS = [
    ("Kylin-Server-V10-SP3-x86_64", "x86_64", ROOT / "x86_64" / "kylin-server-v10-sp3-2403.xml"),
    ("Kylin-Server-V10-SP3-aarch64", "aarch64", ROOT / "aarch64" / "kylin-server-v10-sp3-2403.xml"),
    ("RHEL-8.4-x86_64", "x86_64", ROOT / "x86_64" / "rhel-8.4.xml"),
    ("RHEL-aarch64", "aarch64", ROOT / "aarch64" / "rhel.xml"),
    ("AlmaLinux-8.10-x86_64", "x86_64", ROOT / "x86_64" / "almalinux-8.10.xml"),
    ("AlmaLinux-8.10-aarch64", "aarch64", ROOT / "aarch64" / "almalinux-8.10.xml"),
    ("Rocky-9-x86_64", "x86_64", ROOT / "x86_64" / "rocky-9.xml"),
    ("Rocky-9-aarch64", "aarch64", ROOT / "aarch64" / "rocky-9.xml"),
]


def evr_key(epoch, version, release):
    def parts(text):
        out = []
        buf = ""
        kind = None
        for ch in text:
            now = "d" if ch.isdigit() else "a"
            if kind is None:
                kind = now
                buf = ch
            elif now == kind:
                buf += ch
            else:
                out.append((kind, int(buf) if kind == "d" else buf))
                kind = now
                buf = ch
        if buf:
            out.append((kind, int(buf) if kind == "d" else buf))
        return out

    ep = int(epoch or "0")
    return (ep, parts(version or ""), parts(release or ""))


def load(path: Path):
    root = ET.parse(path).getroot()
    updates = []
    by_name = defaultdict(list)
    for upd in root.findall("update"):
        eid = (upd.findtext("id") or "").strip()
        refs = []
        seen = set()
        for ref in upd.findall(".//reference"):
            if (ref.get("type") or "") != "cve":
                continue
            cid = (ref.get("id") or "").strip()
            if cid.startswith("CVE-") and cid not in seen:
                seen.add(cid)
                refs.append(cid)
        pkgs = []
        for p in upd.findall(".//package"):
            rec = {
                "name": p.get("name") or "",
                "epoch": p.get("epoch") or "0",
                "version": p.get("version") or "",
                "release": p.get("release") or "",
                "arch": p.get("arch") or "",
            }
            pkgs.append(rec)
            by_name[rec["name"]].append(rec)
        updates.append({"id": eid, "refs": refs, "pkgs": pkgs})
    return updates, by_name


def installable(arch: str, host_arch: str) -> bool:
    if arch == "noarch":
        return True
    if arch == host_arch:
        return True
    return host_arch == "x86_64" and arch == "i686"


def main():
    loaded = []
    pool = defaultdict(list)
    for product, arch, path in PRODUCTS:
        updates, by_name = load(path)
        loaded.append((product, arch, updates))
        for name, recs in by_name.items():
            for rec in recs:
                pool[name].append((product, rec))
        n_cve = sum(1 for u in updates if u["refs"])
        print(f"FILE {product} updates={len(updates)} with_ref={n_cve}")

    def newest(name):
        best = None
        best_key = None
        for product, rec in pool[name]:
            key = evr_key(rec["epoch"], rec["version"], rec["release"])
            if best_key is None or key > best_key:
                best_key = key
                best = (product, rec)
        return best

    print("---")
    totals = {"cases": 0, "on_ok": 0, "off_ok": 0}
    rows = []
    reasons = defaultdict(int)
    for product, host_arch, updates in loaded:
        present = set()
        for u in updates:
            for p in u["pkgs"]:
                present.add((p["name"], p["epoch"], p["version"], p["release"], p["arch"]))
        cases = on_ok = off_ok = 0
        local_reasons = defaultdict(int)
        bad_arch = defaultdict(int)
        for u in updates:
            if not u["refs"] or not u["pkgs"]:
                continue
            cases += 1
            on_reqs = [
                (p["name"], p["epoch"], p["version"], p["release"], p["arch"])
                for p in u["pkgs"]
            ]
            on_good = all(installable(t[4], host_arch) for t in on_reqs)
            if on_good:
                on_ok += 1
            else:
                for t in on_reqs:
                    if t[4] not in (host_arch, "noarch"):
                        bad_arch[t[4]] += 1
            off_reqs = []
            fail_kind = None
            for p in u["pkgs"]:
                src_product, src = newest(p["name"])
                req = (p["name"], src["epoch"], src["version"], src["release"], host_arch)
                off_reqs.append(req)
                if req not in present:
                    if src["arch"] == "noarch":
                        kind = "noarch_stamped"
                    elif src_product != product:
                        kind = "other_product"
                    elif src["arch"] != host_arch:
                        kind = "other_arch"
                    else:
                        kind = "evr_mismatch"
                    if fail_kind is None:
                        fail_kind = kind
            off_good = all(t in present and installable(t[4], host_arch) for t in off_reqs)
            if off_good:
                off_ok += 1
            elif fail_kind:
                local_reasons[fail_kind] += 1
                reasons[fail_kind] += 1
        totals["cases"] += cases
        totals["on_ok"] += on_ok
        totals["off_ok"] += off_ok
        rows.append(
            {
                "product": product,
                "cases": cases,
                "on_ok": on_ok,
                "off_ok": off_ok,
                "fail": dict(local_reasons),
            }
        )
        print(
            f"ARM {product} cases={cases} on={on_ok} off={off_ok} "
            f"fail={dict(local_reasons)} on_bad_arch={dict(bad_arch)}"
        )
    print("---")
    out = {"rows": rows, "total": dict(totals), "off_fail_first": dict(reasons)}
    dest = Path(__file__).resolve().parent.parent / "data" / "e4" / "e4_ablation_counts.json"
    dest.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("TOTAL", dict(totals), "off_fail", dict(reasons))
    print(dest)


if __name__ == "__main__":
    main()
