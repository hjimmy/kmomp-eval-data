# Test data

Each directory is one experiment’s inputs or case list. The numbers printed in the evaluation section are the CSV files in `published/`.

| Experiment | Read this |
| --- | --- |
| Bed | `published/bed.csv` |
| E1 | `published/e1_throughput.csv`, `published/e1_queue.csv`. The harness under `schedule-bench/` is not those medians |
| E2 | `published/e2_fleet_scale.csv`, `published/e2_package_dispatch.csv` |
| E3 | `published/table16_corpora.csv`, `updateinfo/`, `e3/kmomp_two_cross_arch_errors.json` |
| E4 | `published/e4_install_success.csv`, `e4/e4_ablation_counts.json`, `e4/e4_cases.csv` |
| E6 | `e6/e6_drift_samples_5000.csv`, `e6/e6_drift_summary.json`, `e6/e6_drift_examples.csv` |
| E7 | `published/e7_migration.csv` |

E3’s `cve_patch_samples_1000.csv` is a constructed sample. It is not the eight-corpus set-equality count.

Canonical updateinfo paths are listed in `updateinfo/README.md`. CentOS 8 is not a corpus: the open CentOS trees used here do not ship updateinfo.
