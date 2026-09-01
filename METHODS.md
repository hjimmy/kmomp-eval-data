# Methods

Each experiment below is the one reported in the testbed evaluation. Numbers in `data/published/` are those reported figures. Where a case file exists, the method section names it.

The bed is `data/published/bed.csv`: three Kunpeng 920 servers, two Hygon C86 servers, and an EMQX 5.x cluster. Clocks are not shared. E1 reports rates and delays on a 60:1 compressed clock. E2 dispatch durations are host count divided by throughput, in seconds, and are not on that clock. E7 is wall-clock time on a 200-node subset of the CentOS 7.6 and CentOS 7.9 sources, reported as approximations.

## E1. Scheduling versus skip-ahead FCFS

The platform scheduler and skip-ahead FCFS see the same concurrency cap, the same constraints, and the same task trace. Execution is simulated on 2,000 hosts. Those hosts are not the 200-node CentOS 7.6/7.9 migration subset.

A scan may share a host and takes about one minute. A repair or an upgrade holds the host alone and takes about 10 minutes or one hour. Time is compressed 60:1. `t_full`, `q_mean`, and scan P95 are measured on the compressed clock.

`t_full` is the steady completion rate, in tasks per second. `q_mean` is the mean time from submission to dispatch, in seconds. Scan P95 is the 95th percentile of that wait for scans.

The daily mix is scan:repair:upgrade = 70:25:5. Each round at C = 50–400 has 8,000 tasks: 5,600 scans, 2,000 repair tasks, and 400 upgrades. C is the global concurrency cap.

Each printed rate or wait is the median of three seeds. The relative difference is the median of the three paired ratios on the same seed, so it need not equal the ratio of the two printed medians. At C = 200 the printed medians are 23.6 and 23.8 tasks/s and the paired-ratio cell is +6%.

`data/schedule-bench/` is the harness: run index, per-run analysis, and the comparison report. Use `data/published/e1_throughput.csv` and `e1_queue.csv` for the evaluation-section tables. Do not treat a single harness row as those medians.

## E2. Fleet dispatch

**Connections.** Locust opens simulated Kylin clients against EMQX. The run starts at 50,000 clients with 4,000 tasks in dispatch and adds 50,000 clients at each step until 200,000 clients hold 200,000 connections. It does not allocate 200,000 machines. After 24 hours the heartbeat has no prolonged or widespread dropout, and scan and the other control-plane functions remain usable. Competitor cells in `e2_fleet_scale.csv` are documented managed-fleet ratings, not a rerun on this bed.

**Package dispatch.** The same package task is issued to 1,000, 2,000, 5,000, and 8,000 hosts. Every platform is capped at 100 tasks in flight. The sweep stops at 8,000 hosts because near 10,000 hosts Ansible AWX barely runs the task. Duration is the host count divided by throughput, rounded to the nearest second. Delivery is the share of hosts outside the failure count.

Platforms: KMOMP, Red Hat Satellite 6.14, Ansible AWX, SUSE Manager 4.3. Package dispatch is the operation they share. A measured KMOMP dispatch to 30,000 hosts at the same cap of 100 yields about 5.3 hosts/s, the same as the 8,000-host cell.

## E3. Package association

A Product is distribution × architecture. One case is one pair (host Product, CVE). The expected set is the package list in that Product’s advisory. Name, epoch, version, and release are compared as an EVR. Architecture is compared on its own: a noarch package stays noarch.

A case is correct when the returned set equals the expected set. Copying another Product’s NEVRA for the same CVE identifier is incorrect.

`data/published/table16_corpora.csv` lists the eight corpora. Each row is that Product’s updateinfo for one architecture. A host is scored against its own architecture’s file. Set equality on these eight corpora is 99.8%. The misses keep the advisory EVR and miss architecture. The two written examples are on C2 and are recorded in `data/e3/kmomp_two_cross_arch_errors.json`.

`data/e3/cve_patch_samples_1000.csv` is a constructed 1,000-case sample, not the eight-corpus set-equality count.

## E4. Association on versus off

E4 does not reuse E3’s cases. Both arms use the same transaction shape: PRE-CHECK, INSTALL, VERIFY, then COMMIT or ROLLBACK. Only the construction of the pending set changes.

- **Off.** For each package name, take the newest EVR in any of the eight scored files and write the host architecture on it, including a noarch package. Do not close dependencies.
- **On.** Host Product only, EVR test, architecture as written in the advisory, dependency closure included.

E4 loads one updateinfo file per Product. The x86_64 host reads `data/updateinfo/x86_64/`. The aarch64 host reads `data/updateinfo/aarch64/`. The Off arm may still take a newer EVR from another file in that pool of eight, then stamp the host architecture on it. Scored files, and only these, are in `e4_install_success.csv`:

- Kylin Server V10 SP3 2403, x86_64 and aarch64
- RHEL 8.4, x86_64
- RHEL, aarch64 (`aarch64/rhel.xml`)
- AlmaLinux 8.10, x86_64 and aarch64
- Rocky Linux 9, x86_64 and aarch64 (the Rocket pair)

A request succeeds when every NEVRA is present in the host Product file and each architecture is the host architecture, i686 on x86_64, or noarch. This is a file test, not a timed `dnf` run on a live host. `data/e4/e4_ablation_counts.json` is the count. `data/e4/e4_cases.csv` is the case list.

Of 3,721 Off failures, 2,543 take a newer EVR from another Product and 1,178 stamp a noarch build with the host architecture. The label comes from the first failing package in the errata.

## E6. Configuration drift

One Product, Kylin-SP3-x86_64. A case is one catalog key on one host: 200 hosts × 25 keys = 5,000 cases. Hosts bind one scene each: 80 Web, 50 database, 30 middleware, 40 with no scene.

The gold label is the drift predicate on the runtime value. The detector applies the same predicate to the value the agent reports. Recall is the share of runtime drifts the report still carries.

Exactly 250 cases (5%) are runtime drifts. The other 4,750 are compliant, including 400 respellings of an approved value. The two misses are collector blind spots: `sshd_config.d` overrides the main file, and the live sysctl value disagrees with the file the agent reads. Both identifiers are in `data/e6/e6_drift_summary.json`.

The case list is `data/e6/e6_drift_samples_5000.csv`. It is generated with seed 20261128 by `scripts/e4_config_drift.py`. Grading runs only after a detection: 123 L1, 103 L2, 22 L3.

## E7. Cross-distribution migration

E7 measures cross-distribution migration on a 200-node subset of the CentOS 7.6 and CentOS 7.9 sources. The destination Product is Kylin V10 SP3. The pipeline is assess, backup, execute, verify, and enroll.

Satellite 6.14, Ansible AWX, and SUSE Manager 4.3 do not support this migration, so each KMOMP time is paired with the manual time for the same step on these 200 nodes.

| Step | KMOMP | Manual | Manual / KMOMP |
| --- | --- | --- | --- |
| Fleet assessment | about 8 min for the fleet | about 2 days | about 360× (2 × 24 × 60 / 8) |
| Migration | about 43 min per node | about 4 h per node | about 5.6× (240 / 43), an 82% reduction |
| CVE-policy enrollment | under 1 h, automatic | 2–3 days per node | 48×–72× against the one-hour bound |

Assessment is a fleet total. Enrollment’s ratio divides the manual range by the one-hour bound. Durations are approximate.
