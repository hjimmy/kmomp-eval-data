#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build the E3 CVE–patch mapping fixture: 1,000 gold samples.

Each sample is one (Product, CVE) mapping task in the five-level ontology
of Section 3.3: Product → Repository → Errata → CVE → RPM.

The four anchor rows copy the package identities already stated for
CVE-2024-1086, CVE-2020-8177, and CVE-2023-4911. Every other CVE id is
an evaluation label (CVE-EVAL-*), not an NVD record, and every other
errata id is an evaluation label. The file stores the gold RPM set.
It does not store per-platform correct/incorrect marks, and it does not
reproduce the 99.8% / 99.2% / 85.0% / 99.0% accuracies.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from random import Random

ROOT = Path(__file__).resolve().parent
OUT_DIR = ROOT / "e3"
SEED = 20241123
N = 1000

# name, archful companions, noarch companions, (kylin ver, rel), (el7), (el8)
FAMILIES = [
    ("openssl", ["openssl-libs"], [], ("1.1.1k", "9.ky10"), ("1.0.2k", "28.el7_9"), ("1.1.1k", "14.el8_9")),
    ("kernel", ["kernel-devel"], [], ("4.19.90", "52.ky10"), ("3.10.0", "1160.119.el7"), ("4.18.0", "553.el8_10")),
    ("curl", ["libcurl"], ["curl-help"], ("7.71.1", "14.ky10"), ("7.29.0", "59.el7_9"), ("7.61.1", "34.el8_9")),
    ("glibc", ["glibc-common"], [], ("2.28", "152.ky10"), ("2.17", "326.el7_9"), ("2.28", "251.el8_10")),
    ("bash", [], [], ("4.4.19", "21.ky10"), ("4.2.46", "34.el7"), ("4.4.19", "14.el8")),
    ("sudo", [], [], ("1.8.29", "8.ky10"), ("1.8.23", "10.el7_9"), ("1.8.29", "10.el8")),
    ("openssh", ["openssh-server", "openssh-clients"], [], ("8.2p1", "9.ky10"), ("7.4p1", "22.el7_9"), ("8.0p1", "19.el8_9")),
    ("systemd", ["systemd-libs"], [], ("239", "58.ky10"), ("219", "78.el7_9"), ("239", "82.el8_10")),
    ("python3", ["python3-libs"], [], ("3.7.9", "12.ky10"), ("3.6.8", "18.el7"), ("3.6.8", "56.el8_9")),
    ("zlib", ["zlib-devel"], [], ("1.2.11", "17.ky10"), ("1.2.7", "20.el7"), ("1.2.11", "25.el8")),
    ("xz", ["xz-libs"], [], ("5.2.4", "4.ky10"), ("5.2.2", "2.el7"), ("5.2.4", "4.el8")),
    ("bzip2", ["bzip2-libs"], [], ("1.0.6", "28.ky10"), ("1.0.6", "13.el7"), ("1.0.6", "26.el8")),
    ("sqlite", ["sqlite-libs"], [], ("3.26.0", "6.ky10"), ("3.7.17", "8.el7_9"), ("3.26.0", "19.el8")),
    ("nss", ["nspr"], [], ("3.53.1", "4.ky10"), ("3.44.0", "7.el7_9"), ("3.53.1", "17.el8_9")),
    ("gnutls", ["gnutls-utils"], [], ("3.6.14", "8.ky10"), ("3.3.29", "9.el7_9"), ("3.6.14", "8.el8_9")),
    ("bind", ["bind-libs"], [], ("9.11.21", "6.ky10"), ("9.11.4", "26.el7_9"), ("9.11.26", "6.el8_9")),
    ("httpd", ["httpd-tools"], [], ("2.4.37", "21.ky10"), ("2.4.6", "97.el7_9"), ("2.4.37", "62.el8_9")),
    ("nginx", [], [], ("1.18.0", "3.ky10"), ("1.16.1", "3.el7"), ("1.14.1", "9.el8")),
    ("mariadb", ["mariadb-server"], [], ("10.3.28", "6.ky10"), ("5.5.68", "1.el7"), ("10.3.28", "1.el8")),
    ("postgresql", ["postgresql-libs"], [], ("12.6", "2.ky10"), ("9.2.24", "7.el7_9"), ("10.21", "2.el8")),
    ("vim-minimal", [], [], ("8.2", "4.ky10"), ("7.4.629", "8.el7_9"), ("8.0.1763", "19.el8")),
    ("wget", [], [], ("1.20.3", "2.ky10"), ("1.14", "18.el7_9"), ("1.19.5", "11.el8")),
    ("rsync", [], [], ("3.1.3", "7.ky10"), ("3.1.2", "10.el7"), ("3.1.3", "14.el8")),
    ("tar", [], [], ("1.32", "2.ky10"), ("1.26", "35.el7"), ("1.30", "6.el8")),
    ("coreutils", [], [], ("8.32", "4.ky10"), ("8.22", "24.el7"), ("8.30", "13.el8")),
    ("shadow-utils", [], [], ("4.6", "11.ky10"), ("4.1.5.1", "25.el7"), ("4.6", "8.el8")),
    ("pam", [], [], ("1.3.1", "8.ky10"), ("1.1.8", "23.el7"), ("1.3.1", "16.el8")),
    ("krb5-libs", [], [], ("1.17", "9.ky10"), ("1.15.1", "55.el7"), ("1.17", "9.el8")),
    ("openldap", ["openldap-clients"], [], ("2.4.46", "15.ky10"), ("2.4.44", "22.el7"), ("2.4.46", "18.el8")),
    ("cups", ["cups-libs"], [], ("2.2.13", "4.ky10"), ("1.6.3", "51.el7"), ("2.2.6", "40.el8")),
    ("polkit", [], [], ("0.115", "6.ky10"), ("0.112", "26.el7"), ("0.115", "13.el8")),
    ("dbus", ["dbus-libs"], [], ("1.12.16", "5.ky10"), ("1.10.24", "15.el7"), ("1.12.8", "14.el8")),
    ("libxml2", [], [], ("2.9.10", "6.ky10"), ("2.9.1", "6.el7_9"), ("2.9.7", "9.el8")),
    ("expat", [], [], ("2.2.9", "3.ky10"), ("2.1.0", "12.el7_9"), ("2.2.5", "8.el8")),
    ("freetype", [], [], ("2.10.2", "2.ky10"), ("2.8", "14.el7"), ("2.9.1", "5.el8")),
    ("libpng", [], [], ("1.6.34", "5.ky10"), ("1.5.13", "8.el7"), ("1.6.34", "5.el8")),
    ("perl", ["perl-libs"], [], ("5.26.3", "416.ky10"), ("5.16.3", "299.el7"), ("5.26.3", "419.el8")),
    ("ruby", ["ruby-libs"], [], ("2.5.8", "5.ky10"), ("2.0.0.648", "36.el7"), ("2.5.5", "118.el8")),
    ("java-1.8.0-openjdk", ["java-1.8.0-openjdk-headless"], [], ("1.8.0.272", "1.ky10"), ("1.8.0.262", "1.el7"), ("1.8.0.272", "1.el8")),
    ("ca-certificates", [], [], ("2020.2.41", "1.ky10"), ("2020.2.41", "1.el7"), ("2020.2.41", "1.el8")),
]

PRODUCTS = [
    ("Kylin-Server-V10-SP3-x86_64", "x86_64", "ky10", "KYLIN-SA"),
    ("Kylin-Server-V10-SP3-aarch64", "aarch64", "ky10", "KYLIN-SA"),
    ("CentOS-7-x86_64", "x86_64", "el7", "RHSA"),
    ("RHEL-8-x86_64", "x86_64", "el8", "RHSA"),
    ("OracleLinux-7-x86_64", "x86_64", "el7", "ELSA"),
]

FAMILY_BY_NAME = {row[0]: row for row in FAMILIES}


def nevra(name: str, version: str, release: str, arch: str) -> str:
    return f"{name}-{version}-{release}.{arch}"


def older_release(release: str) -> str:
    head, sep, tail = release.partition(".")
    if head.isdigit():
        head = str(max(1, int(head) - 2))
    return head + sep + tail


def evr_for(family: tuple, stream: str) -> tuple[str, str]:
    if stream == "ky10":
        return family[3]
    if stream == "el7":
        return family[4]
    return family[5]


def rpm_set(family: tuple, version: str, release: str, arch: str, *, include_noarch: bool) -> list[str]:
    names = [family[0], *family[1]]
    rows = [nevra(name, version, release, arch) for name in names]
    if include_noarch:
        rows.extend(nevra(name, version, release, "noarch") for name in family[2])
    return rows


def errata_id(kind: str, n: int) -> str:
    if kind == "KYLIN-SA":
        return f"KYLIN-SA-2024:{n:04d}"
    if kind == "ELSA":
        return f"ELSA-2024:{n:04d}"
    return f"RHSA-2024:{n:04d}"


def anchor_rows() -> list[dict]:
    """Package identities copied from Section 3.3 and the CentOS appendix."""
    return [
        {
            "sample_id": "S0001",
            "case_class": "direct",
            "product": "Kylin-Server-V10-SP3-x86_64",
            "arch": "x86_64",
            "repository": "update",
            "errata": "KYLIN-SA-2024:0123",
            "cve": "CVE-2024-1086",
            "gold_rpms": [
                "openssl-1.1.1k-7.ky10.x86_64",
                "openssl-libs-1.1.1k-7.ky10.x86_64",
            ],
            "installed_rpms": [
                "openssl-1.1.1k-5.ky10.x86_64",
                "openssl-libs-1.1.1k-5.ky10.x86_64",
            ],
            "distractor_rpms": [],
            "note": "Section 3.3 anchor. Host inventory is the older EVR openssl-1.1.1k-5.",
        },
        {
            "sample_id": "S0002",
            "case_class": "cross_distribution",
            "product": "CentOS-7-x86_64",
            "arch": "x86_64",
            "repository": "update",
            "errata": "RHSA-2024:1234",
            "cve": "CVE-2024-1086",
            "gold_rpms": [
                "openssl-1.0.2k-26.el7_9.x86_64",
                "openssl-libs-1.0.2k-26.el7_9.x86_64",
            ],
            "installed_rpms": [
                "openssl-1.0.2k-24.el7_9.x86_64",
                "openssl-libs-1.0.2k-24.el7_9.x86_64",
            ],
            "distractor_rpms": [
                "openssl-1.1.1k-7.ky10.x86_64",
                "openssl-libs-1.1.1k-7.ky10.x86_64",
            ],
            "note": "Same CVE as S0001. Gold is the CentOS-7 Product RPM, not the Kylin RPM.",
        },
        {
            "sample_id": "S0003",
            "case_class": "direct",
            "product": "Kylin-Server-V10-SP3-x86_64",
            "arch": "x86_64",
            "repository": "update",
            "errata": "KYSA-202203-1027",
            "cve": "CVE-2020-8177",
            "gold_rpms": [
                "curl-7.71.1-12.ky10.x86_64",
                "libcurl-7.71.1-12.ky10.x86_64",
                "curl-help-7.71.1-12.ky10.noarch",
            ],
            "installed_rpms": [
                "curl-7.71.1-10.ky10.x86_64",
                "libcurl-7.71.1-10.ky10.x86_64",
            ],
            "distractor_rpms": [],
            "note": "Section 3.3 anchor. curl-help is noarch and belongs in the gold set.",
        },
        {
            "sample_id": "S0004",
            "case_class": "direct",
            "product": "Kylin-Server-V10-SP3-x86_64",
            "arch": "x86_64",
            "repository": "update",
            "errata": "KYLIN-SA-2023:0891",
            "cve": "CVE-2023-4911",
            "gold_rpms": [
                "glibc-2.28-150.ky10.x86_64",
                "glibc-common-2.28-150.ky10.x86_64",
            ],
            "installed_rpms": [
                "glibc-2.28-140.ky10.x86_64",
                "glibc-common-2.28-140.ky10.x86_64",
            ],
            "distractor_rpms": [],
            "note": "Section 3.3 anchor. Installed glibc is 2.28-140, the older EVR in the worked example.",
        },
    ]


def build_generated(rng: Random, start: int, count: int, case_class: str) -> list[dict]:
    rows = []
    products = PRODUCTS
    if case_class == "cross_arch":
        products = [p for p in PRODUCTS if p[1] == "aarch64"]
    for offset in range(count):
        n = start + offset
        product, arch, stream, kind = products[offset % len(products)]
        if case_class == "cross_distribution":
            product, arch, stream, kind = PRODUCTS[offset % len(PRODUCTS)]
        family = FAMILIES[(n + 3) % len(FAMILIES)]
        version, release = evr_for(family, stream)
        gold = rpm_set(family, version, release, arch, include_noarch=True)
        installed_rel = older_release(release)
        if offset % 10 < 7:
            installed = rpm_set(family, version, installed_rel, arch, include_noarch=False)
        else:
            installed = []
        distractors: list[str] = []
        note = "Direct Product-scoped mapping. Gold arch matches the host Product."
        if case_class == "cross_distribution":
            other = next(p for p in PRODUCTS if p[2] != stream)
            ov, orel = evr_for(family, other[2])
            distractors = rpm_set(family, ov, orel, other[1], include_noarch=False)
            note = (
                f"Same package family on {other[0]}. Gold is the {product} RPM."
            )
        elif case_class == "cross_arch":
            wrong_arch = "x86_64"
            distractors = rpm_set(family, version, release, wrong_arch, include_noarch=False)
            distractors.append(nevra(family[0] + "-debuginfo", version, release, wrong_arch))
            note = (
                "Cross-arch edge. Advisory also lists the x86_64 build and a debuginfo package. "
                "Gold keeps the aarch64 packages and any noarch companion."
            )
        repo = "update"
        if offset % 20 == 0:
            repo = "custom"
        elif offset % 17 == 0:
            repo = "base"
        rows.append(
            {
                "sample_id": f"S{n:04d}",
                "case_class": case_class,
                "product": product,
                "arch": arch,
                "repository": repo,
                "errata": errata_id(kind, 2000 + n),
                "cve": f"CVE-EVAL-{n:04d}",
                "gold_rpms": gold,
                "installed_rpms": installed,
                "distractor_rpms": distractors,
                "note": note,
            }
        )
    return rows


def composition(rows: list[dict]) -> dict:
    by_class: dict[str, int] = {}
    by_product: dict[str, int] = {}
    for row in rows:
        by_class[row["case_class"]] = by_class.get(row["case_class"], 0) + 1
        by_product[row["product"]] = by_product.get(row["product"], 0) + 1
    return {"by_case_class": by_class, "by_product": by_product}


def main() -> None:
    anchors = anchor_rows()
    rng = Random(SEED)
    generated = []
    generated.extend(build_generated(rng, 5, 857, "direct"))
    generated.extend(build_generated(rng, 862, 99, "cross_distribution"))
    generated.extend(build_generated(rng, 961, 40, "cross_arch"))
    rows = anchors + generated
    if len(rows) != N:
        raise SystemExit(f"expected {N} rows, got {len(rows)}")
    ids = [r["sample_id"] for r in rows]
    if len(set(ids)) != N:
        raise SystemExit("sample_id collision")
    for row in rows:
        if row["case_class"] == "cross_arch":
            if any(rpm.endswith(".x86_64") for rpm in row["gold_rpms"]):
                raise SystemExit(f"cross-arch gold contains x86_64: {row['sample_id']}")
            if row["arch"] != "aarch64":
                raise SystemExit(f"cross-arch host is not aarch64: {row['sample_id']}")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        "provenance": (
            "Synthetic E3 fixture for the 1,000-sample CVE–patch mapping task. "
            "S0001–S0004 copy the Section 3.3 / CentOS-appendix package identities "
            "for CVE-2024-1086, CVE-2020-8177, and CVE-2023-4911. "
            "Every other CVE id (CVE-EVAL-*) and errata id is an evaluation label, not an NVD or vendor advisory. "
            "gold_rpms is the reference mapping for that Product. "
            "This file does not label KMOMP, Satellite, Ansible AWX, or SUSE Manager correct or incorrect."
        ),
        "seed": SEED,
        "count": N,
        "composition": composition(rows),
        "fields": {
            "case_class": "direct | cross_distribution | cross_arch",
            "gold_rpms": "RPM NEVRAs that the Product-scoped mapper should emit",
            "installed_rpms": "older EVR already on the host, or empty when the package is absent",
            "distractor_rpms": "same-CVE packages that belong to another Product or arch and must stay out of the gold set",
        },
        "samples": rows,
    }
    json_path = OUT_DIR / "cve_patch_samples_1000_synthetic.json"
    csv_path = OUT_DIR / "cve_patch_samples_1000_synthetic.csv"
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    fields = [
        "sample_id",
        "case_class",
        "product",
        "arch",
        "repository",
        "errata",
        "cve",
        "gold_rpms",
        "installed_rpms",
        "distractor_rpms",
        "note",
    ]
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            flat = dict(row)
            for key in ("gold_rpms", "installed_rpms", "distractor_rpms"):
                flat[key] = ";".join(row[key])
            writer.writerow(flat)
    print(json_path)
    print(csv_path)
    print(json.dumps(payload["composition"], ensure_ascii=False))


if __name__ == "__main__":
    main()
