# KMOMP testbed evaluation

Open data and methods for the KMOMP testbed evaluation (Section 5). The repository holds the published tables, the case files those tables are counted from, and the scripts that recount E4 and rebuild the E3 and E6 samples.

KMOMP is the Kylin Migration and Operations Management Platform. This repository does not ship the platform. It ships the evaluation record.

## Bed

Five servers run KMOMP on Kylin V10 SP3 2403: three Kunpeng 920 and two Hygon C86. The broker is an EMQX 5.x cluster on a 1 GbE lab network. The row-level record is `data/published/bed.csv`.

The experiments do not share one fleet or one clock.

| Experiment | What is measured | Clock and fleet |
| --- | --- | --- |
| E1 | Scheduler versus skip-ahead FCFS | 2,000 simulated hosts, time compressed 60:1 |
| E2 connections | EMQX connections under Locust | Simulated clients, up to 200,000 connections. Not 200,000 machines |
| E2 dispatch | Package dispatch at 100 tasks in flight | 1,000 / 2,000 / 5,000 / 8,000 hosts, wall-clock hosts/s |
| E3 | Advisory RPM set equality | Eight Product updateinfo files |
| E4 | Install success, association off and on | Eight updateinfo files, file-presence test |
| E6 | Configuration drift | 200 hosts of Product Kylin-SP3-x86_64, 5,000 cases |
| E7 | CentOS 7.6/7.9 to Kylin V10 SP3 | 200-node subset of those sources |

There is no E5. E3 and E4 are separate experiments. Satellite 6.14, Ansible AWX, and SUSE Manager 4.3 appear in the dispatch comparison. They have no CentOS 7.6/7.9 to Kylin path, so they are absent from E7.

## Test data

| Path | Contents |
| --- | --- |
| `data/published/` | Tables reported in the evaluation section |
| `data/updateinfo/` | Updateinfo XML, one canonical file per Product and architecture |
| `data/e3/` | Two cross-architecture association examples, and a constructed 1,000-case sample |
| `data/e4/` | Install counts and one row per errata for the eight scored files |
| `data/e6/` | 5,000 drift cases, a short extract, and the summary |
| `data/schedule-bench/` | Scheduler harness index and analysis. These rows are not the E1 medians |

Published tables:

| File | Experiment |
| --- | --- |
| `bed.csv` | Section 5.1 |
| `e1_throughput.csv`, `e1_queue.csv` | E1 |
| `e2_fleet_scale.csv`, `e2_package_dispatch.csv` | E2 |
| `table16_corpora.csv` | E3 corpora. Eight rows, C1–C8 |
| `e4_install_success.csv` | E4. 4,720 cases, On 4,720, Off 999 |
| `e7_migration.csv` | E7 |

`METHODS.md` defines each metric. `data/README.md` maps every test file to the experiment that uses it.

## Reproduce

Python 3.9 or newer. The scripts use the standard library only.

```bash
python scripts/e4_ablation_counts.py
python scripts/e4_export_cases.py
python scripts/check_published.py
```

`e4_ablation_counts.py` rewrites `data/e4/e4_ablation_counts.json` from `data/updateinfo/<arch>/`. `check_published.py` checks that JSON against `data/published/e4_install_success.csv`, and checks the E1, E6, and E7 published files against the figures named in `METHODS.md`.

E3 scores each host against its own architecture file. E4’s On arm requests the NEVRAs in that file. E4’s Off arm takes the newest EVR of the package name across the eight files and stamps the host architecture on it. A request succeeds when every NEVRA is present in the host Product file and each architecture is the host architecture, `i686` on x86_64, or `noarch`.

## Not in this repository

- Customer reports, including any joint report with a named bank.
- Product performance PDFs.
- Scheduler raw `events.csv` and `snapshots.csv` traces.
- The scheduler bench setup note. It records a local Redis password and machine-specific paths.

Loose XML files placed directly under `data/updateinfo/` are not loaded. The scripts read `data/updateinfo/x86_64/` and `data/updateinfo/aarch64/`.

## License

MIT. See `LICENSE`. The case files are released on the same terms. They are test records, not a customer fleet.
