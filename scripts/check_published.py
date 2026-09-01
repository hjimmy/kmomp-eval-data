#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Check published tables against the case files and the reported figures.

Does not recompute E1 or E2. Those tables are the reported medians and the
dispatch sheet. E4 is checked against e4_ablation_counts.json. E6 is checked
against e6_drift_summary.json.
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PUB = ROOT / "data" / "published"


def fail(message: str) -> None:
    print("FAIL", message)
    sys.exit(1)


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def main() -> None:
    corpora = read_csv(PUB / "table16_corpora.csv")
    ids = [row["id"] for row in corpora]
    if ids != [f"C{i}" for i in range(1, 9)]:
        fail(f"table16 ids {ids}")
    if any("CentOS" in row["distribution"] for row in corpora):
        fail("CentOS updateinfo is not a corpus")

    bed = read_csv(PUB / "bed.csv")
    by_component = {row["component"]: row["configuration"] for row in bed}
    if "Kunpeng 920" not in by_component["servers_x3"]:
        fail("bed servers_x3")
    if "Hygon C86" not in by_component["servers_x2"]:
        fail("bed servers_x2")
    if not by_component["migration_subset"].startswith("200 nodes"):
        fail("bed migration subset")

    e1 = read_csv(PUB / "e1_throughput.csv")
    at_250 = next(row for row in e1 if row["C"] == "250")
    if at_250["platform_tasks_per_s"] != "24.7" or at_250["fcfs_tasks_per_s"] != "25.4":
        fail(f"E1 C=250 {at_250}")
    at_200 = next(row for row in e1 if row["C"] == "200")
    if at_200["paired_ratio"] != "+6%":
        fail("E1 C=200 paired ratio")

    counts = json.loads((ROOT / "data" / "e4" / "e4_ablation_counts.json").read_text(encoding="utf-8"))
    published = read_csv(PUB / "e4_install_success.csv")
    total = counts["total"]
    if (total["cases"], total["on_ok"], total["off_ok"]) != (4720, 4720, 999):
        fail(f"E4 json total {total}")
    all_row = next(row for row in published if row["product"] == "ALL")
    if (all_row["cases"], all_row["on_ok"], all_row["off_ok"]) != ("4720", "4720", "999"):
        fail(f"E4 published total {all_row}")
    by_product = {row["product"]: row for row in counts["rows"]}
    if by_product["RHEL-aarch64"]["cases"] != 805 or by_product["RHEL-aarch64"]["off_ok"] != 69:
        fail("E4 RHEL aarch64")
    for row in published:
        if row["product"] == "ALL":
            continue
        src = by_product[row["product"]]
        if (int(row["cases"]), int(row["on_ok"]), int(row["off_ok"])) != (
            src["cases"],
            src["on_ok"],
            src["off_ok"],
        ):
            fail(f"E4 mismatch {row['product']}")

    drift = json.loads((ROOT / "data" / "e6" / "e6_drift_summary.json").read_text(encoding="utf-8"))
    confusion = drift["confusion"]
    if (confusion["tp"], confusion["fp"], confusion["fn"], confusion["tn"]) != (248, 0, 2, 4750):
        fail(f"E6 confusion {confusion}")
    if drift["items"] != 5000 or drift["seed"] != 20261128:
        fail("E6 size or seed")

    e7 = read_csv(PUB / "e7_migration.csv")
    steps = [row["step"] for row in e7]
    if steps != ["fleet_assessment", "mean_migration", "cve_policy_enrollment"]:
        fail(f"E7 steps {steps}")

    print("ok", "corpora", len(corpora), "e4", total["cases"], "e6", drift["items"], "e7", len(e7))


if __name__ == "__main__":
    main()
