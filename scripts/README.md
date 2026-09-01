# Scripts

E3 and E4 are separate. Each reads `data/updateinfo/<arch>/<product>.xml` for the host architecture. The install counter does not substitute the other architecture’s updateinfo for a host.

```bash
python e4_ablation_counts.py
python e4_export_cases.py
```

`e4_ablation_counts.py` rewrites `data/e4/e4_ablation_counts.json` from the eight files in `data/updateinfo/README.md`, including `aarch64/rhel.xml`. `e4_export_cases.py` rewrites `data/e4/e4_cases.csv`. `check_published.py` checks the published CSV and JSON files against those counts and against the E1, E6, and E7 figures.

`e3_build_arch_errors.py` reads the paired Kylin Server V10 SP3 files and rewrites `data/e3/kmomp_two_cross_arch_errors.json`.

`e3_from_updateinfo.py` reads the Kylin x86_64 updateinfo. `e3_gen_cve_patch_samples.py` builds the constructed 1,000-case sample. `e4_config_drift.py` regenerates the E6 corpus with seed 20261128. Point its output at a new directory if you do not want to overwrite `data/e6/`.
