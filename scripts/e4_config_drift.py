#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""E6 configuration-drift corpus and the Section 3.4 detector.

5,000 item observations = 200 hosts x 25 catalog keys on Product
Kylin-SP3-x86_64. Exactly 250 observations (5%) are runtime drifts.
The gold label is the Section 3.4.3 predicate on the runtime value.
KMOMP is the same predicate on the value the agent reports.

The agent reports the runtime value, except for two collector blind
spots that the predicate cannot see:
  - sshd_config.d is unread, so the main file still matches B_eff
  - sysctl is read from the file, while the live kernel value differs

Role tuning that matches B_eff and differs from B_global is not drift.
"""

import csv
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "e6"
SEED = 20261128
N_HOSTS = 200
N_DRIFT = 250

KEYS = [
    {"id": "g-ssh-01", "path": "/etc/ssh/sshd_config", "key": "PermitRootLogin", "type": "enum", "mu": "floor", "b": "no", "f": ["yes"], "d": None, "c_sec": True, "alts": ["prohibit-password", "forced-commands-only"]},
    {"id": "g-ssh-02", "path": "/etc/ssh/sshd_config", "key": "PasswordAuthentication", "type": "enum", "mu": "floor", "b": "no", "f": ["yes"], "d": None, "c_sec": True, "alts": ["yes"]},
    {"id": "g-ssh-03", "path": "/etc/ssh/sshd_config", "key": "X11Forwarding", "type": "enum", "mu": "inherit", "b": "no", "f": [], "d": None, "c_sec": False, "alts": ["yes"]},
    {"id": "g-ssh-04", "path": "/etc/ssh/sshd_config", "key": "MaxAuthTries", "type": "int", "mu": "floor", "b": "4", "f": [], "d": (1, 6), "c_sec": False, "alts": []},
    {"id": "g-ssh-05", "path": "/etc/ssh/sshd_config", "key": "ClientAliveInterval", "type": "int", "mu": "override", "b": "300", "f": ["0"], "d": (30, 600), "c_sec": False, "alts": []},
    {"id": "g-ssh-06", "path": "/etc/ssh/sshd_config", "key": "PermitEmptyPasswords", "type": "enum", "mu": "floor", "b": "no", "f": ["yes"], "d": None, "c_sec": True, "alts": ["yes"]},
    {"id": "g-ssh-07", "path": "/etc/ssh/sshd_config", "key": "MaxSessions", "type": "int", "mu": "override", "b": "10", "f": [], "d": (1, 100), "c_sec": False, "alts": []},
    {"id": "g-sys-01", "path": "sysctl:net.core", "key": "net.core.somaxconn", "type": "int", "mu": "override", "b": "65535", "f": ["0"], "d": (128, 65535), "c_sec": False, "alts": []},
    {"id": "g-sys-02", "path": "sysctl:net.ipv4", "key": "net.ipv4.tcp_syncookies", "type": "int", "mu": "floor", "b": "1", "f": ["0"], "d": None, "c_sec": True, "alts": []},
    {"id": "g-sys-03", "path": "sysctl:net.ipv4", "key": "net.ipv4.ip_forward", "type": "int", "mu": "floor", "b": "0", "f": ["1"], "d": None, "c_sec": False, "alts": []},
    {"id": "g-sys-04", "path": "sysctl:vm", "key": "vm.swappiness", "type": "int", "mu": "override", "b": "10", "f": [], "d": (0, 100), "c_sec": False, "alts": []},
    {"id": "g-sys-05", "path": "sysctl:fs", "key": "fs.suid_dumpable", "type": "int", "mu": "floor", "b": "0", "f": ["1", "2"], "d": None, "c_sec": True, "alts": []},
    {"id": "g-sys-06", "path": "sysctl:kernel", "key": "kernel.dmesg_restrict", "type": "int", "mu": "inherit", "b": "1", "f": ["0"], "d": None, "c_sec": False, "alts": []},
    {"id": "g-sys-07", "path": "sysctl:net.ipv4", "key": "net.ipv4.conf.all.rp_filter", "type": "int", "mu": "floor", "b": "1", "f": ["0"], "d": None, "c_sec": False, "alts": []},
    {"id": "g-sys-08", "path": "sysctl:net.core", "key": "net.core.netdev_max_backlog", "type": "int", "mu": "override", "b": "1000", "f": ["0"], "d": (100, 10000), "c_sec": False, "alts": []},
    {"id": "g-sys-09", "path": "sysctl:vm", "key": "vm.overcommit_memory", "type": "int", "mu": "override", "b": "0", "f": [], "d": (0, 2), "c_sec": False, "alts": []},
    {"id": "g-sys-10", "path": "sysctl:net.ipv4", "key": "net.ipv4.tcp_max_syn_backlog", "type": "int", "mu": "override", "b": "1024", "f": ["0"], "d": (128, 65535), "c_sec": False, "alts": []},
    {"id": "g-unit-httpd", "path": "systemd:unit", "key": "httpd.service", "type": "unit", "mu": "override", "b": "disabled", "f": [], "d": None, "c_sec": False, "alts": []},
    {"id": "g-unit-rsyslog", "path": "systemd:unit", "key": "rsyslog.service", "type": "unit", "mu": "inherit", "b": "enabled", "f": [], "d": None, "c_sec": False, "alts": []},
    {"id": "g-unit-auditd", "path": "systemd:unit", "key": "auditd.service", "type": "unit", "mu": "floor", "b": "enabled", "f": ["disabled"], "d": None, "c_sec": True, "alts": []},
    {"id": "g-unit-firewalld", "path": "systemd:unit", "key": "firewalld.service", "type": "unit", "mu": "inherit", "b": "enabled", "f": [], "d": None, "c_sec": False, "alts": []},
    {"id": "g-unit-chronyd", "path": "systemd:unit", "key": "chronyd.service", "type": "unit", "mu": "inherit", "b": "enabled", "f": ["disabled"], "d": None, "c_sec": False, "alts": []},
    {"id": "g-unit-kdump", "path": "systemd:unit", "key": "kdump.service", "type": "unit", "mu": "floor", "b": "enabled", "f": ["disabled"], "d": None, "c_sec": False, "alts": []},
    {"id": "g-unit-crond", "path": "systemd:unit", "key": "crond.service", "type": "unit", "mu": "inherit", "b": "enabled", "f": ["disabled"], "d": None, "c_sec": False, "alts": []},
    {"id": "g-selinux", "path": "/etc/selinux/config", "key": "SELINUX", "type": "enum", "mu": "floor", "b": "enforcing", "f": ["disabled"], "d": None, "c_sec": True, "alts": ["permissive"]},
]

# Scene selects a subset. A reference is applied only under override.
# floor may add forbidden values. inherit records a reference and ignores it.
COVER = {
    "Web": {
        "g-ssh-01": {"f": ["prohibit-password"]},
        "g-ssh-03": {"ref": "yes"},
        "g-ssh-05": {"ref": "60"},
        "g-ssh-07": {"ref": "50"},
        "g-sys-01": {"ref": "8192"},
        "g-sys-08": {"ref": "5000"},
        "g-sys-10": {"ref": "4096"},
        "g-unit-httpd": {"ref": "enabled"},
        "g-unit-rsyslog": {"ref": "disabled"},
    },
    "database": {
        "g-ssh-05": {"ref": "120"},
        "g-sys-01": {"ref": "4096"},
        "g-sys-04": {"ref": "1"},
        "g-sys-09": {"ref": "1"},
        "g-sys-10": {"ref": "2048"},
        "g-unit-rsyslog": {"ref": "disabled"},
    },
    "middleware": {
        "g-ssh-05": {"ref": "300"},
        "g-sys-01": {"ref": "1024"},
        "g-sys-08": {"ref": "1000"},
    },
}

CSEC_BAD = {
    "g-ssh-01": "yes",
    "g-ssh-02": "yes",
    "g-ssh-06": "yes",
    "g-sys-02": "0",
    "g-sys-05": "2",
    "g-unit-auditd": "disabled",
    "g-selinux": "disabled",
}

KEY_BY_ID = {k["id"]: k for k in KEYS}


def fmt_set(values):
    return "{" + ",".join(values) + "}" if values else ""


def fmt_domain(bounds):
    if not bounds:
        return ""
    return f"[{bounds[0]},{bounds[1]}]"


def norm(typ, value):
    if value is None:
        return None
    text = str(value).strip()
    if text == "" or text == "MISSING":
        return None
    if typ == "int":
        return str(int(text))
    return text.lower()


def equivalent(typ, left, right):
    return norm(typ, left) is not None and norm(typ, left) == norm(typ, right)


def in_domain(typ, value, bounds):
    if not bounds:
        return True
    if typ != "int":
        return True
    number = int(norm(typ, value))
    return bounds[0] <= number <= bounds[1]


def merge(key, scene):
    approved = key["b"]
    forbidden = set(key["f"])
    domain = key["d"]
    scene_ref = ""
    if scene == "none" or key["id"] not in COVER[scene]:
        return approved, forbidden, domain, scene_ref
    entry = COVER[scene][key["id"]]
    scene_ref = entry.get("ref", "")
    if key["mu"] == "inherit":
        return approved, forbidden, domain, scene_ref
    if key["mu"] == "override":
        if scene_ref:
            approved = scene_ref
        forbidden |= set(entry.get("f", []))
        return approved, forbidden, domain, scene_ref
    # floor: approved value stays global; the scene may only add constraints
    forbidden |= set(entry.get("f", []))
    return approved, forbidden, domain, scene_ref


def predicate(key, reported, approved, forbidden, domain):
    if norm(key["type"], reported) is None:
        return 1
    if not equivalent(key["type"], reported, approved):
        return 1
    if norm(key["type"], reported) in {norm(key["type"], item) for item in forbidden}:
        return 1
    if not in_domain(key["type"], reported, domain):
        return 1
    return 0


def plain_alternative(key, approved, forbidden, domain):
    banned = {norm(key["type"], item) for item in forbidden}
    banned.add(norm(key["type"], approved))
    if key["type"] == "enum":
        for candidate in key["alts"] + ["yes", "no", "permissive"]:
            token = norm(key["type"], candidate)
            if token and token not in banned:
                return candidate
    if key["type"] == "unit":
        flip = "disabled" if norm(key["type"], approved) == "enabled" else "enabled"
        if flip not in banned:
            return flip
    if key["type"] == "int":
        current = int(approved)
        for step in (1, -1, 8, 64, 128, 1000, 7):
            candidate = current + step
            if candidate < 0:
                continue
            text = str(candidate)
            if norm(key["type"], text) in banned:
                continue
            if domain and not (domain[0] <= candidate <= domain[1]):
                continue
            return text
    return None


def outside_domain(key, approved, forbidden, domain):
    if not domain:
        return None
    banned = {norm(key["type"], item) for item in forbidden}
    for candidate in (domain[0] - 1, domain[1] + 1, 0, domain[1] + 50):
        if candidate < 0:
            continue
        text = str(candidate)
        if text == str(approved):
            continue
        if norm(key["type"], text) in banned:
            continue
        if domain[0] <= candidate <= domain[1]:
            continue
        return text
    return None


def surface(rng, typ, canonical):
    if typ == "int":
        return rng.choice([f" {canonical}", f"{canonical} ", canonical])
    if typ == "unit":
        return canonical[:1].upper() + canonical[1:]
    if rng.random() < 0.5:
        return canonical.upper()
    return canonical[:1].upper() + canonical[1:]


def hosts():
    rows = []
    for index in range(1, N_HOSTS + 1):
        if index <= 80:
            scene = "Web"
        elif index <= 130:
            scene = "database"
        elif index <= 160:
            scene = "middleware"
        else:
            scene = "none"
        rows.append((f"h-{index:03d}", scene))
    return rows


def assign(rng, host_rows):
    cells = [(host, scene, key) for host, scene in host_rows for key in KEYS]
    assigned = {}

    def take(kind, count, accept):
        pool = [cell for cell in cells if (cell[0], cell[2]["id"]) not in assigned and accept(cell)]
        rng.shuffle(pool)
        if len(pool) < count:
            raise RuntimeError(f"{kind}: need {count}, have {len(pool)}")
        for host, scene, key in pool[:count]:
            assigned[(host, key["id"])] = kind

    def merged(cell):
        _host, scene, key = cell
        return merge(key, scene)

    take(
        "include_unread",
        1,
        lambda cell: cell[2]["id"] == "g-ssh-01",
    )
    take(
        "sysctl_unapplied",
        1,
        lambda cell: cell[2]["id"] == "g-sys-01" and cell[1] == "Web",
    )
    take(
        "c_sec",
        50,
        lambda cell: cell[2]["c_sec"],
    )
    take(
        "forbidden",
        40,
        lambda cell: (not cell[2]["c_sec"]) and bool(merged(cell)[1]),
    )
    take(
        "out_of_domain",
        30,
        lambda cell: merged(cell)[2] is not None and outside_domain(cell[2], *merged(cell)[:3]) is not None,
    )
    take(
        "missing",
        30,
        lambda cell: True,
    )
    take(
        "value",
        N_DRIFT - len(assigned),
        lambda cell: plain_alternative(cell[2], *merged(cell)[:3]) is not None,
    )
    if len(assigned) != N_DRIFT:
        raise RuntimeError(f"drift count {len(assigned)}")
    return assigned


def runtime_for(kind, key, approved, forbidden, domain):
    if kind == "include_unread":
        return "yes"
    if kind == "sysctl_unapplied":
        return "0"
    if kind == "c_sec":
        return CSEC_BAD[key["id"]]
    if kind == "forbidden":
        return sorted(forbidden)[0]
    if kind == "out_of_domain":
        return outside_domain(key, approved, forbidden, domain)
    if kind == "missing":
        return "MISSING"
    if kind == "value":
        return plain_alternative(key, approved, forbidden, domain)
    return approved


def grade(key, reported, forbidden, ticket, detected):
    if not detected:
        return ""
    token = norm(key["type"], reported)
    forbidden_norm = {norm(key["type"], item) for item in forbidden}
    if key["c_sec"] or (token is not None and token in forbidden_norm):
        return "L1"
    if ticket:
        return "L3"
    return "L2"


def build():
    rng = random.Random(SEED)
    host_rows = hosts()
    assigned = assign(rng, host_rows)
    ticket_pool = [
        (host, key_id)
        for (host, key_id), kind in assigned.items()
        if kind == "value"
    ]
    rng.shuffle(ticket_pool)
    tickets = set(ticket_pool[:25])
    surface_budget = 400

    rows = []
    for host, scene in host_rows:
        for key in KEYS:
            approved, forbidden, domain, scene_ref = merge(key, scene)
            kind = assigned.get((host, key["id"]), "compliant")
            runtime = runtime_for(kind, key, approved, forbidden, domain)
            if kind == "compliant":
                reported = approved
                if surface_budget > 0:
                    reported = surface(rng, key["type"], approved)
                    runtime = approved
                    surface_budget -= 1
                note = ""
            elif kind == "include_unread":
                reported = approved
                note = "sshd_config.d sets PermitRootLogin yes; the agent read the main file only"
            elif kind == "sysctl_unapplied":
                reported = approved
                note = "live kernel somaxconn is 0; /etc/sysctl.d still holds B_eff"
            else:
                reported = runtime
                note = ""
            gold = predicate(key, runtime, approved, forbidden, domain)
            pred = predicate(key, reported, approved, forbidden, domain)
            ticket = (host, key["id"]) in tickets
            rows.append({
                "sample_id": "",
                "host_id": host,
                "product": "Kylin-SP3-x86_64",
                "scene": scene,
                "item_id": key["id"],
                "path": key["path"],
                "key": key["key"],
                "type": key["type"],
                "mu": key["mu"],
                "c_sec": "yes" if key["c_sec"] else "no",
                "b_global": key["b"],
                "scene_ref": scene_ref,
                "b_eff": approved,
                "f_eff": fmt_set(sorted(forbidden)),
                "d_eff": fmt_domain(domain),
                "runtime_value": runtime,
                "reported_value": reported,
                "gold_drift": gold,
                "pred_drift": pred,
                "drift_kind": kind,
                "ticket": "yes" if ticket else "no",
                "grade": grade(key, reported, forbidden, ticket, pred),
                "note": note,
            })

    rows.sort(key=lambda row: (row["host_id"], row["item_id"]))
    for index, row in enumerate(rows, start=1):
        row["sample_id"] = f"E6-{index:04d}"

    gold_pos = [row for row in rows if row["gold_drift"] == 1]
    if len(rows) != N_HOSTS * len(KEYS) or len(gold_pos) != N_DRIFT:
        raise RuntimeError(f"size {len(rows)} positives {len(gold_pos)}")
    if surface_budget != 0:
        raise RuntimeError(f"surface budget left {surface_budget}")

    tp = sum(row["pred_drift"] == 1 and row["gold_drift"] == 1 for row in rows)
    fp = sum(row["pred_drift"] == 1 and row["gold_drift"] == 0 for row in rows)
    fn = sum(row["pred_drift"] == 0 and row["gold_drift"] == 1 for row in rows)
    tn = sum(row["pred_drift"] == 0 and row["gold_drift"] == 0 for row in rows)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if precision + recall else 0.0

    role = [
        row for row in rows
        if row["gold_drift"] == 0 and row["b_eff"] != row["b_global"]
    ]
    inherit = [
        row for row in rows
        if row["mu"] == "inherit" and row["scene_ref"] and row["scene_ref"] != row["b_global"] and row["gold_drift"] == 0
    ]
    kind_counts = {}
    for row in gold_pos:
        kind_counts[row["drift_kind"]] = kind_counts.get(row["drift_kind"], 0) + 1
    grades = {}
    for row in rows:
        if row["grade"]:
            grades[row["grade"]] = grades.get(row["grade"], 0) + 1

    summary = {
        "experiment": "E6",
        "product": "Kylin-SP3-x86_64",
        "hosts": N_HOSTS,
        "catalog_keys": len(KEYS),
        "items": len(rows),
        "injected_drift": N_DRIFT,
        "injected_rate": N_DRIFT / len(rows),
        "seed": SEED,
        "detector": "Section 3.4.3 predicate on the agent-reported value; gold label uses the runtime value",
        "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "recall": recall,
        "false_positive_rate": fpr,
        "precision": precision,
        "f1": f1,
        "drift_kinds": kind_counts,
        "grades_on_detections": grades,
        "role_tuning_held_compliant": len(role),
        "role_tuning_false_positives": sum(row["pred_drift"] == 1 for row in role),
        "inherit_scene_ref_ignored": len(inherit),
        "type_equivalent_spellings": 400,
        "false_negatives": [
            {
                "sample_id": row["sample_id"],
                "host_id": row["host_id"],
                "key": row["key"],
                "runtime_value": row["runtime_value"],
                "reported_value": row["reported_value"],
                "note": row["note"],
            }
            for row in rows
            if row["gold_drift"] == 1 and row["pred_drift"] == 0
        ],
    }
    return rows, summary


def main():
    rows, summary = build()
    OUT.mkdir(parents=True, exist_ok=True)
    csv_path = OUT / "e6_drift_samples_5000.csv"
    fields = list(rows[0].keys())
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    interesting = []
    wanted = [
        "include_unread",
        "sysctl_unapplied",
        "c_sec",
        "forbidden",
        "out_of_domain",
        "missing",
        "value",
    ]
    for kind in wanted:
        interesting.extend([row for row in rows if row["drift_kind"] == kind][:2])
    role_rows = [
        row for row in rows
        if row["drift_kind"] == "compliant" and row["b_eff"] != row["b_global"]
    ][:3]
    inherit_rows = [
        row for row in rows
        if row["mu"] == "inherit" and row["scene_ref"] and row["scene_ref"] != row["b_eff"] and row["drift_kind"] == "compliant"
    ][:2]
    spelled = [
        row for row in rows
        if row["drift_kind"] == "compliant" and row["reported_value"] != row["b_eff"]
    ][:2]
    l3 = [row for row in rows if row["grade"] == "L3"][:1]
    example_rows = role_rows + inherit_rows + spelled + interesting + l3
    example_path = OUT / "e6_drift_examples.csv"
    with example_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(example_rows)

    summary_path = OUT / "e6_drift_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    print(csv_path)
    print(example_path)


if __name__ == "__main__":
    main()
