# AttackGraph2Bounds_Agent

Code for **Paper A**: calibrated upper/lower bounds on MulVAL attack graphs under partial
observability. A synthetic network family with exact ground truth (S1) is observed through a
defender-side observation model (S2a); fact-level scorers are trained and thresholds are chosen
with conformal risk control (CRC) to produce `G_low ⊆ truth ⊆ G_up` (S2b); a stress benchmark
amplifies the hard cases (S3bench). A reimplementation of the ThreatWeaver baseline on AIT-LDS is
included for comparison.

This repository holds **source code, configs, seeds and data splits only**. Generated networks,
MulVAL outputs, trained scorers, final metrics and figures are not committed; see
[`DATA.md`](DATA.md) for where raw data and large artefacts are stored.

## Layout

| Path | What it is |
|---|---|
| `S1/` | Synthetic network family generator (templates from AIT-LDS and CAM-LDS, vulnerability DB, MulVAL ground truth `M(F*)`) and its correctness checks (fixpoint, round-trip vs NetworkModel, real-network reproduction, vulnerability recheck, report). Configs in `S1/config/`. |
| `S2a/` | Observation model (O / D / C facts) and motivation experiment E1 (figures 1–3). |
| `S2b/` | Fact-level scorers (GBDT, template), CRC calibration, interval and budget figures (4–7). |
| `S3bench/` | Stress benchmark: correlated vulnerability truth, endpoint-level documentation drift, witness GBDT, per-class thresholds, verification-budget strategies, ROC. |
| `data_preprocessing/` | Shared AIT/CAM-LDS preprocessing: OVAL/OSV/NVD/CPE matching, services, network model, derived-fact schema and bindings. |
| `MulVAL/` | MulVAL runtime setup (`setup_runtime.py`) and inference wrapper (`generate_groundtruth.py`) used by S1. Upstream MulVAL is the git submodule `MulVAL/upstream` (risksense/mulval @ `07d279f`). |
| `ThreatWeaver/` | Reimplementation of the ThreatWeaver baseline on AIT-LDS (own requirements in `ThreatWeaver/requirements.txt`). |
| `splits/` | Train / calibration / test / fidelity assignment of every S1 network (`fitted.csv`, `random.csv`). |
| `requirements.txt` | Python dependencies for the Paper A pipeline. |

Each stage folder has a `运行说明.txt` (run instructions, Chinese) with the exact commands, runtimes
and outputs.

## Setup

```bash
git clone --recurse-submodules https://github.com/HYJTQF7/AttackGraph2Bounds_Agent.git
cd AttackGraph2Bounds_Agent
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python MulVAL/setup_runtime.py        # builds .tools/mulval-runtime
```

Then place the raw datasets under `dataset/` and `data/` as listed in [`DATA.md`](DATA.md).

## Reproducing the pipeline

All commands run from the repository root with `PYTHONHASHSEED=0`. Outputs go to
`generate_network/` (git-ignored).

```bash
# S1: shared steps (once)
python -B -u S1/step1_extract_templates.py
python -B -u S1/step2_build_vulndb.py
python -B -u S1/step6_check_reproduce.py
# S1: per family (repeat with --family random)
python -B -u S1/step3_generate.py        --family fitted
python -B -u S1/step4_run_mulval.py      --family fitted
python -B -u S1/step4b_check_fixpoint.py --family fitted --apply
python -B -u S1/step5_check_round_trip.py --family fitted
python -B -u S1/step7_check_vulns_format.py --family fitted
python -B -u S1/step8_report.py          --family fitted
# S2a
python -B -u S2a/step1_observe_e1.py --workers 4
python -B -u S2a/step2_figures.py
# S2b
python -B -u S2b/step1_train_tables.py --workers 6
python -B -u S2b/step2_train_scorers.py
OMP_NUM_THREADS=1 python -B -u S2b/step3_evaluate_grid.py --workers 7 --tiers 25 50 100
OMP_NUM_THREADS=1 python -B -u S2b/step3_evaluate_grid.py --workers 4 --tiers 200
python -B -u S2b/step4_crc_figures.py
OMP_NUM_THREADS=1 python -B -u S2b/step5_budget_curve.py --workers 6 --per-stratum 12
# S3bench
OMP_NUM_THREADS=2 python -B -u S3bench/step1_train.py --workers 6
python -B -u S3bench/step1b_class_grids.py
OMP_NUM_THREADS=1 python -B -u S3bench/step2_grid.py --workers 6 --tiers 25 50
OMP_NUM_THREADS=1 python -B -u S3bench/step2_grid.py --workers 5 --tiers 100
python -B -u S3bench/step3_crc.py
OMP_NUM_THREADS=1 python -B -u S3bench/step4_budget.py --workers 4 --tiers 25 50
OMP_NUM_THREADS=1 python -B -u S3bench/step4_budget.py --workers 6 --tiers 100
python -B -u S3bench/step5_roc.py
```

## Seeds and splits

| Stage | Config | Seed |
|---|---|---|
| S1 fitted family | `S1/config/family_v1.yaml` | `20261120` (per-network seeds derived from family, template, tier, index); candidate inclusion seed `42`, p = 0.1 |
| S1 random family | `S1/config/family_random_v1.yaml` | overrides of the fitted config |
| S2a | `S2a/config/observe_v1.yaml` | `20261128` |
| S2b | `S2b/config/s2b_v1.yaml` | `20261128` |
| S3bench | `S3bench/config/bench_v1.yaml` | `20261129` |

S1 splits are deterministic from `split_fractions` (train 0.5 / calibration 0.25 / test 0.25)
in the config; the realised assignment of all 3,400 networks per family is frozen in `splits/`.
S2b/S3bench sub-splits of the calibration set (CRC part vs. over-report check part) are derived
from the stage seeds above.

## Not in this repository (added later)

- Small example networks with ground truth.
- Final metrics tables and key result figures used in the paper.
