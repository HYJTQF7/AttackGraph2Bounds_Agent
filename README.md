# AttackGraph2Bounds_Agent

Code for **Paper A**: calibrated lower and upper bounds on MulVAL attack graphs when the defender
sees only part of the network, plus a verification agent that narrows the bounds by probing.

**The problem, in ML terms.** An attack graph is computed by a fixed rule engine from a set of
facts about the network: which host can reach which port, which software is vulnerable, and so
on. In practice part of those facts is unobserved or only documented, and the documentation can
be wrong. We treat every hidden fact as a binary prediction target. A frozen classifier scores
each one, and conformal risk control picks thresholds so that

```
G_low  ⊆  G_true  ⊆  G_up        (each side holds with probability ≥ 1 − ε on a new network)
```

The guarantee carries over from fact sets to graphs because the rule engine is monotone: more
facts never remove a conclusion. A verification agent then decides which hidden facts to check,
so that the interval shrinks as fast as possible.

This repository holds **source code, configs, seeds and data splits only**. Generated networks,
MulVAL outputs, trained scorers, metrics and figures are not committed. [`DATA.md`](DATA.md)
says where raw data and large artefacts are stored.

## The agent pipeline

```mermaid
flowchart LR
  G["1 Generation<br/>network + true facts T<br/>G_true = closure_R(T)"] --> O["2 Observation<br/>O / D / C"]
  O --> S["3 Scoring<br/>s(f) = P(f ∈ T)<br/>frozen GBDT"]
  S --> C["4 Calibration<br/>CRC thresholds<br/>F_low, F_up"]
  C --> D["5 Derivation<br/>rules R (monotone)<br/>G_low, G_up"]
  D --> R["6 Decision<br/>min-cut remediation<br/>(TODO)"]
  D --> V["7 Verification agent<br/>probe policy"]
  V -- "probe → update O" --> C
```

| # | Stage | What it does | Code (`a2b/`) | Status |
|---|---|---|---|---|
| 1 | **Generation** (S1) | Simulated enterprise network (hosts, roles, software, documented vs. actual firewall rules) and its true fact set T. The ground truth is G_true = closure_R(T). | `generation/` (network, reach, vuln, netmodel) | done |
| 2 | **Observation / hiding** (S2a) | Splits what the defender knows into **O** (observed, always true), **D** (documented but unverified, may be false) and **C** (plausible candidates, mostly false). Two masks are available: random gaps and sensor coverage holes. | `observation/observe.py`; stress variant `observation/stress.py` | done |
| 3 | **Scoring** (M1/M2) | Per-fact features from defender-visible data only. The GBDT hidden-fact scorer is trained offline and then frozen. A template-frequency baseline is included. | `scoring/` (features, scorers, witness, metrics) | done |
| 4 | **Calibration** (M3, M4) | Threshold grid from training-score quantiles. CRC picks τ_up and (τ_low^D, τ_low^C). Upper bound F_up = O ∪ D ∪ {f ∈ C : s ≥ τ_up}. Lower bound F_low = O ∪ {f ∈ D ∪ C : s ≥ τ_low}. | `calibration/` (thresholds, crc, bounds) | M3 done; **M4 Γ-sensitivity not implemented** |
| 5 | **Derivation engine** | MulVAL rules R, deterministic and monotone, map a fact set to G_low / G_up. Back ends are pluggable: a fast Python least model (default) or the unmodified MulVAL/XSB runtime. Graph drawing is kept separate. | `derivation/` (engine, fixpoint, mulval_inputs, mulval_xsb); drawing in `visualization.py` | done |
| 6 | **Downstream decision** | Remediation on the interval, e.g. min cut. | `decision/` (placeholder) | **not implemented** |
| 7 | **Verification agent** (M5/S3) | Loop: probe a fact in F_up \ F_low, update O, recalibrate, re-derive. Five fixed probe policies: random, most-uncertain, interval-host, frontier, one-step VoI. | `verification/` (loop, policies) | heuristics done; **learned multi-step policy and IPW recalibration not implemented** |

Shared code: `a2b/common.py` (config, RNG, I/O) and `a2b/compat.py` (loads scorer pickles
written before v0.2).

Glossary: *hacl* = host access control list entry, i.e. "source can reach destination:port".
*vulExists* = a CVE is present in a program on a host. *execCode(h, perm)* = the attacker can run
code on host h. *closure_R(F)* = everything the rules R derive from facts F. *CRC* = conformal
risk control. *WSR* = Waudby-Smith and Ramdas betting confidence bound. *VoI* = value of
information.

## Repository layout

| Path | What it is |
|---|---|
| `a2b/` | Reusable pipeline library, with one subpackage per stage (table above). Importing it reads no data. |
| `configs/` | YAML configs: `generation/` (network families, service catalog), `observation/` (O/D/C masks), `scoring/` (S2b scorer, grids, ε), `stress/` (S3bench). |
| `experiments/S1_generation/` | Stage 1 drivers: templates, vulnerability DB, generating 2 × 3,400 networks, MulVAL ground truth, and correctness checks (fixpoint, round trip, reproduction, vulnerability recheck, report). |
| `experiments/S2a_observation_E1/` | Stage 2 motivation experiment E1 (figures 1–3): observed-only vs. documented vs. allow-all graphs. |
| `experiments/S2b_scoring_CRC/` | Stages 3 to 5 on S1 networks: feature tables, scorers, grid evaluation, CRC, figures 4–6. Also figure 7, a simple 3-policy budget curve. |
| `experiments/S3bench_stress/` | Stress benchmark: correlated vulnerability truth, documentation drift, witness GBDT, per-class CRC (figures B1–B3, B5), and stage 7 budget curves with all 5 probe policies (figure B4). |
| `ThreatWeaver/` | Baseline: our reimplementation of ThreatWeaver on AIT-LDS. It has its own requirements in `ThreatWeaver/requirements.txt`. |
| `data_preprocessing/` | Shared AIT / CAM-LDS preprocessing: OVAL/OSV/NVD/CPE matching, services, network model, derived-fact schema. The `legacy_*` modules are used only by ThreatWeaver. |
| `MulVAL/` | Upstream MulVAL as a git submodule (`MulVAL/upstream`, risksense/mulval @ `07d279f`), plus `setup_runtime.py`, which builds `.tools/mulval-runtime`. |
| `splits/` | Frozen train / calibration / test / fidelity assignment of every S1 network. |
| `tests/` | Unit and smoke tests that need no data. |

Each experiment folder has a `运行说明.txt` (run notes, in Chinese) with exact commands, runtimes
and outputs.

### Where did my file go? (v0.1 → v0.2)

| v0.1 path | v0.2 path |
|---|---|
| `S1/lib_common.py` | `a2b/common.py` |
| `S1/lib_network.py`, `lib_reach.py`, `lib_vuln.py`, `lib_netmodel.py` | `a2b/generation/network.py`, `reach.py`, `vuln.py`, `netmodel.py` |
| `S1/lib_fixpoint.py`, `S1/lib_mulval.py` | `a2b/derivation/fixpoint.py`, `a2b/derivation/mulval_inputs.py` |
| `MulVAL/generate_groundtruth.py` | `a2b/derivation/mulval_xsb.py` (SVG drawing: `a2b/visualization.py`) |
| `S2a/lib_observe.py` | `a2b/observation/observe.py`, with `Closure` moved to `a2b/derivation/engine.py` |
| `S2b/lib_s2b.py` | features: `a2b/scoring/features.py`; scorers: `a2b/scoring/scorers.py`; grids: `a2b/calibration/thresholds.py`; config helpers stay in `experiments/S2b_scoring_CRC/lib_s2b.py` |
| CRC functions in `S2b/step4_crc_figures.py` | `a2b/calibration/crc.py` (`auc_scores` moved to `a2b/scoring/metrics.py`) |
| `S3bench/lib_bench.py` | `StressPrepared`: `a2b/observation/stress.py`; witness features and `FeatureGBDT`: `a2b/scoring/witness.py`; per-class thresholds: `a2b/calibration/thresholds.py`; config helpers stay in `experiments/S3bench_stress/lib_bench.py` |
| probe loop and policies inside `S3bench/step4_budget.py`, `S2b/step5_budget_curve.py` | `a2b/verification/loop.py`, `a2b/verification/policies.py`, and `a2b/calibration/bounds.py` |
| `S1/step*.py`, `S2a/step*.py`, `S2b/step*.py`, `S3bench/step*.py` | `experiments/S1_generation/`, `experiments/S2a_observation_E1/`, `experiments/S2b_scoring_CRC/`, `experiments/S3bench_stress/` (same file names) |
| `S1/config/*.yaml`, `S2a/config/`, `S2b/config/`, `S3bench/config/` | `configs/generation/`, `configs/observation/`, `configs/scoring/`, `configs/stress/` |

Output folders (`generate_network/...`), seeds and random-number keys are unchanged, so existing
artefacts on disk stay valid. Scorer pickles written by v0.1 load through `a2b.compat.load_pickle`.

## Setup

```bash
git clone --recurse-submodules https://github.com/HYJTQF7/AttackGraph2Bounds_Agent.git
cd AttackGraph2Bounds_Agent
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python MulVAL/setup_runtime.py        # builds .tools/mulval-runtime
python -m pytest tests -q             # no data needed
```

Then place the raw datasets under `dataset/` and `data/` as listed in [`DATA.md`](DATA.md).

## Reproducing the pipeline

Run all commands from the repository root with `PYTHONHASHSEED=0`. Outputs go to
`generate_network/`, which git ignores.

```bash
# Stage 1 (S1): shared steps (once)
python -B -u experiments/S1_generation/step1_extract_templates.py
python -B -u experiments/S1_generation/step2_build_vulndb.py
python -B -u experiments/S1_generation/step6_check_reproduce.py
# Stage 1 (S1): per family (repeat with --family random)
python -B -u experiments/S1_generation/step3_generate.py         --family fitted
python -B -u experiments/S1_generation/step4_run_mulval.py       --family fitted
python -B -u experiments/S1_generation/step4b_check_fixpoint.py  --family fitted --apply
python -B -u experiments/S1_generation/step5_check_round_trip.py --family fitted
python -B -u experiments/S1_generation/step7_check_vulns_format.py --family fitted
python -B -u experiments/S1_generation/step8_report.py           --family fitted
# Stage 2 (S2a, motivation experiment E1)
python -B -u experiments/S2a_observation_E1/step1_observe_e1.py --workers 4
python -B -u experiments/S2a_observation_E1/step2_figures.py
# Stages 3-5 (S2b)
python -B -u experiments/S2b_scoring_CRC/step1_train_tables.py --workers 6
python -B -u experiments/S2b_scoring_CRC/step2_train_scorers.py
OMP_NUM_THREADS=1 python -B -u experiments/S2b_scoring_CRC/step3_evaluate_grid.py --workers 7 --tiers 25 50 100
OMP_NUM_THREADS=1 python -B -u experiments/S2b_scoring_CRC/step3_evaluate_grid.py --workers 4 --tiers 200
python -B -u experiments/S2b_scoring_CRC/step4_crc_figures.py
OMP_NUM_THREADS=1 python -B -u experiments/S2b_scoring_CRC/step5_budget_curve.py --workers 6 --per-stratum 12
# Stress benchmark + stage 7 (S3bench)
OMP_NUM_THREADS=2 python -B -u experiments/S3bench_stress/step1_train.py --workers 6
python -B -u experiments/S3bench_stress/step1b_class_grids.py
OMP_NUM_THREADS=1 python -B -u experiments/S3bench_stress/step2_grid.py --workers 6 --tiers 25 50
OMP_NUM_THREADS=1 python -B -u experiments/S3bench_stress/step2_grid.py --workers 5 --tiers 100
python -B -u experiments/S3bench_stress/step3_crc.py
OMP_NUM_THREADS=1 python -B -u experiments/S3bench_stress/step4_budget.py --workers 4 --tiers 25 50
OMP_NUM_THREADS=1 python -B -u experiments/S3bench_stress/step4_budget.py --workers 6 --tiers 100
python -B -u experiments/S3bench_stress/step5_roc.py
```

## Seeds and splits

| Stage | Config | Seed |
|---|---|---|
| S1 fitted family | `configs/generation/family_v1.yaml` | `20261120` (per-network seeds derived from family, template, tier, index); candidate inclusion seed `42`, p = 0.1 |
| S1 random family | `configs/generation/family_random_v1.yaml` | overrides of the fitted config |
| S2a | `configs/observation/observe_v1.yaml` | `20261128` |
| S2b | `configs/scoring/s2b_v1.yaml` | `20261128` |
| S3bench | `configs/stress/bench_v1.yaml` | `20261129` |

S1 splits are deterministic from `split_fractions` in the config (train 0.5 / calibration 0.25 /
test 0.25). The realised assignment of all 3,400 networks per family is frozen in `splits/`. The
S2b and S3bench sub-splits of the calibration set (CRC part vs. over-report check part) are
derived from the stage seeds above.

## Versions

Releases are git tags. Earlier versions are never overwritten.

| Tag | Content |
|---|---|
| `v0.1-baseline` | Code after the first cleanup, organised by experiment stage (S1/S2a/S2b/S3bench). |
| `v0.2` | Restructured around the agent pipeline (this layout). Behaviour is unchanged. |

```bash
git tag -l                                  # list versions
git checkout v0.1-baseline                  # look at an old version (read-only, "detached HEAD")
git switch main                             # back to the latest
git diff v0.1-baseline v0.2 --stat          # what changed between two versions
git worktree add ../a2b-v0.1 v0.1-baseline  # keep an old version in a separate folder
```

## Not in this repository (added later)

- Small example networks with ground truth.
- Final metrics tables and key result figures used in the paper.
